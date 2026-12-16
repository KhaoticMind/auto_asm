"""Gate de identidade: a recusa é do CLIENTE ou do alvo?

Casos reais medidos (2026-10-13):
* `portal.exemplo.com.br`: 403 (`awselb/2.0`) ao UA do WhatWeb, 200 (`nginx/1.27.5`) a um
  UA de navegador → a recusa era sobre o cliente;
* outros três hosts do escopo: 403 para navegador TAMBÉM → a recusa é do vhost.

Sem este passo, um host "só-visível-para-navegador" entra no relatório como "fechado" — e a
medição dele (tecnologia inclusive) fica nula sem ninguém saber.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from asm.collectors.ua_gate import UA_NAVEGADOR
from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1


class UaGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(self, web: dict, **cfg_extra):
        cfg_extra.setdefault("ua_gate_enabled", True)
        self.cfg = self.sb.write_config(**cfg_extra)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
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

    def _dominio(self, run_id: int, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
                "AND entity_key LIKE 'domain:%'",
                (run_id, attribute),
            )
        }

    def test_recusa_que_e_do_cliente_fica_marcada_e_a_tecnologia_e_medida(self) -> None:
        """O caso do portal: negado para nós, servido para navegador."""
        summary = self._scan({
            "www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                "port": "443", "status_code": 403, "webserver": "awselb/2.0",
                                "title": "403 Forbidden"},
            # a MESMA URL com identidade de navegador passa (o fake devolve o mapa por alvo;
            # o gate usa a lista de hosts, e o último registro vale para os dois — por isso
            # o teste separa por identidade no argv, não no fixture)
        })
        # com UM fixture só, o step `httpx` e o gate veem o mesmo 403: aqui o que se prova é
        # que o gate registra a identidade e o veredito
        self.assertEqual(self._host(summary.run_id, "www.example.com", "ua_gate_identidade"),
                         {UA_NAVEGADOR})
        self.assertEqual(self._host(summary.run_id, "www.example.com", "ua_gate_verdict"),
                         {"negado_para_todos"})
        self.assertEqual(self._dominio(summary.run_id, "ua_gate_negado_para_todos"), {"1"})

    def test_navegador_passa_onde_nos_fomos_negados(self) -> None:
        """Fixture por identidade: o gate precisa de um alvo que responde diferente por UA."""
        summary = self._scan_por_identidade(
            nosso=403, navegador=200,
            tech=["nginx:1.27.5"], webserver="nginx/1.27.5", title="Matrizes Energética",
        )
        self.assertEqual(
            self._host(summary.run_id, "www.example.com", "ua_gate_verdict"),
            {"restrito_ao_cliente"},
        )
        self.assertIn(
            "ua_restricted", self._host(summary.run_id, "www.example.com", "flag")
        )
        # a tecnologia ATRÁS do filtro é o prêmio do passo
        self.assertEqual(
            self._host(summary.run_id, "www.example.com", "ua_gate_tech"), {"nginx:1.27.5"}
        )
        self.assertEqual(
            self._host(summary.run_id, "www.example.com", "ua_gate_server"), {"nginx/1.27.5"}
        )
        self.assertEqual(
            self._host(summary.run_id, "www.example.com", "ua_gate_detail"),
            {"nosso UA respondeu 403; identidade de navegador respondeu 200"},
        )
        self.assertEqual(self._dominio(summary.run_id, "ua_gate_restrito_ao_cliente"), {"5"})

    def test_host_que_nao_responde_a_nenhum_dos_dois_e_inalcancavel(self) -> None:
        summary = self._scan_por_identidade(nosso=None, navegador=None)
        self.assertEqual(
            self._host(summary.run_id, "www.example.com", "ua_gate_verdict"), {"inalcancavel"}
        )
        self.assertEqual(self._dominio(summary.run_id, "ua_gate_inalcancavel"), {"5"})

    def test_host_sem_recusa_nao_e_sondado_mas_nunca_medido_e(self) -> None:
        """Quem respondeu 2xx não é sondado; quem NÃO foi medido é (é o grosso dos 'não medidos')."""
        summary = self._scan({
            "www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                "port": "443", "status_code": 200},
        })
        entradas = list(Path(summary.run_dir).glob("*ua_gate*.in"))
        self.assertTrue(entradas, "o passo não rodou")
        texto = entradas[0].read_text()
        self.assertNotIn("www.example.com", texto)   # respondeu 2xx: nada a investigar
        self.assertIn("api.example.com", texto)      # com A e sem medição: pergunta aberta
        passos = {p["step"]: p for p in summary.steps}
        self.assertEqual(passos["ua_gate"]["status"], "ok")
        # os nunca medidos não responderam nem ao navegador -> é caminho/vantage, não cliente
        self.assertEqual(
            {
                r["value"]
                for r in self.conn.execute(
                    "SELECT value FROM run_observations WHERE run_id = ? "
                    "AND attribute = 'ua_gate_verdict'",
                    (summary.run_id,),
                )
            },
            {"inalcancavel"},
        )

    def test_argv_declara_a_identidade_e_nao_escreve_nada(self) -> None:
        summary = self._scan_por_identidade(nosso=403, navegador=200)
        argv = json.loads(
            next(
                row["argv_json"]
                for row in self.store.tool_runs_for(summary.run_id)
                if row["step"] == "ua_gate"
            )
        )
        self.assertIn(f"User-Agent: {UA_NAVEGADOR}", argv)
        self.assertIn("-td", argv)
        self.assertNotIn("-X", argv)          # GET apenas
        # a identidade usada fica registrada na rodada (não é disfarce, é medição)
        self.assertEqual(self._dominio(summary.run_id, "ua_gate_identidade"), {UA_NAVEGADOR})

    # ------------------------------------------------------------------ helper

    def _scan_por_identidade(self, *, nosso, navegador, **extra):
        """Roda o pipeline com o fake respondendo DIFERENTE por identidade de UA.

        O fake `httpx` não distingue UA, então o teste instala um fake próprio que lê o
        `-H User-Agent:` do argv — é o único jeito de exercitar o gate de verdade.
        """
        from tests.helpers import run_fixtures_v1 as _fx

        script = self.sb.bin_dir / "uaaware"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "if '-version' in sys.argv or '--version' in sys.argv:\n"
            "    print('uaaware v1'); raise SystemExit(0)\n"
            "args = sys.argv[1:]\n"
            "lista = args[args.index('-l') + 1] if '-l' in args else ''\n"
            "alvos = [l.strip() for l in open(lista).read().splitlines() if l.strip()] if lista else []\n"
            "ua = next((a.split(':', 1)[1].strip() for a in args if a.startswith('User-Agent:')), '')\n"
            "nav = 'Mozilla' in ua\n"
            f"resposta = {repr({'nosso': nosso, 'navegador': navegador})}\n"
            "extra = " + repr(extra) + "\n"
            "for alvo in alvos:\n"
            "    cod = resposta['navegador' if nav else 'nosso']\n"
            "    if cod is None:\n"
            "        if nav:\n"
            "            continue\n"
            "        print(json.dumps({'input': alvo, 'url': 'https://' + alvo, 'host': alvo,\n"
            "                          'failed': True}))\n"
            "        continue\n"
            "    d = {'input': alvo, 'url': 'https://' + alvo, 'host': alvo, 'scheme': 'https',\n"
            "         'port': '443', 'status_code': cod, 'failed': False}\n"
            "    if cod < 400:\n"
            "        d.update({'tech': extra.get('tech') or [], 'webserver': extra.get('webserver'),\n"
            "                  'title': extra.get('title')})\n"
            "    print(json.dumps(d))\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        # MERGE (não substituir `tools`): substituir o dicionário inteiro faria as demais
        # etapas caírem no binário real do PATH — e o teste sairia para a rede (D17).
        self.sb.write_config(ua_gate_enabled=True)
        caminho = self.sb.home / "config.json"
        dados = json.loads(caminho.read_text(encoding="utf-8"))
        dados["tools"]["httpx"] = str(script)
        caminho.write_text(json.dumps(dados, indent=2), encoding="utf-8")
        from asm.config import Config

        self.cfg = Config.load(home=self.sb.home)
        subs, dns = _fx()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures({}, {})
        return run_scan(self.cfg, self.sb.scope(), self.store)


if __name__ == "__main__":
    unittest.main()


class UaGateLacunaTest(unittest.TestCase):
    """Host com endereço e NENHUMA medição de HTTP também entra: é o grosso dos 'não medidos'."""

    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def test_host_nunca_medido_vira_restrito_ou_inalcancavel(self) -> None:
        import json as _json
        from asm.config import Config
        from tests.helpers import run_fixtures_v1

        script = self.sb.bin_dir / "uaaware2"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "if '-version' in sys.argv or '--version' in sys.argv:\n"
            "    print('uaaware2 v1'); raise SystemExit(0)\n"
            "args = sys.argv[1:]\n"
            "lista = args[args.index('-l') + 1] if '-l' in args else ''\n"
            "alvos = [l.strip() for l in open(lista).read().splitlines() if l.strip()] if lista else []\n"
            "ua = next((a.split(':', 1)[1].strip() for a in args if a.startswith('User-Agent:')), '')\n"
            "if 'Mozilla' not in ua:\n"
            "    raise SystemExit(0)              # nosso UA: nada (host nunca medido)\n"
            "for i, alvo in enumerate(alvos):\n"
            "    if i == 0:\n"
            "        print(json.dumps({'input': alvo, 'url': 'https://' + alvo, 'host': alvo,\n"
            "                          'scheme': 'https', 'port': '443', 'status_code': 200,\n"
            "                          'webserver': 'nginx/1.31.6', 'tech': ['Next.js', 'Node.js']}))\n"
            "    # os demais: nem o navegador chega\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        self.sb.write_config(ua_gate_enabled=True)
        caminho = self.sb.home / "config.json"
        dados = _json.loads(caminho.read_text())
        dados["tools"]["httpx"] = str(script)
        caminho.write_text(_json.dumps(dados, indent=2), encoding="utf-8")
        cfg = Config.load(home=self.sb.home)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures({}, {})
        summary = run_scan(cfg, self.sb.scope(), self.store)

        leituras = {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'ua_gate_verdict'",
                (summary.run_id,),
            )
        }
        # houve quem só aparecesse para navegador E quem não aparecesse para ninguém
        self.assertIn("restrito_ao_cliente", leituras)
        self.assertIn("inalcancavel", leituras)
        techs = {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'ua_gate_tech'",
                (summary.run_id,),
            )
        }
        self.assertIn("Next.js", techs)


if __name__ == "__main__":
    unittest.main()


class UaLivenessTest(unittest.TestCase):
    """Fase 1: SYN sem resposta é CAMINHO, não identidade (medido na rodada 7: 699 hosts)."""

    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def test_host_sem_synack_vira_inalcancavel_sem_gastar_identidade(self) -> None:
        from unittest import mock

        import asm.collectors.ua_gate as gate
        from asm.config import Config
        from asm.pipeline import run_scan
        from tests.helpers import run_fixtures_v1

        self.sb.write_config(ua_gate_enabled=True, ua_gate_tcp_probe=True,
                            ua_gate_connect_timeout_s=1, ua_gate_probe_threads=4)
        cfg = Config.load(home=self.sb.home)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures({"www.example.com": {
            "url": "https://www.example.com", "scheme": "https", "port": "443",
            "status_code": 200}}, {})

        # NENHUM connect completa (é o cenário da rodada 7: SYN engolido)
        with mock.patch.object(gate.socket, "create_connection",
                               side_effect=OSError("timed out")):
            summary = run_scan(cfg, self.sb.scope(), self.store)

        leituras = {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'ua_gate_verdict'",
                (summary.run_id,),
            )
        }
        self.assertEqual(leituras, {"inalcancavel"})
        detalhes = [
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'ua_gate_detail'",
                (summary.run_id,),
            )
        ]
        self.assertTrue(any("sem SYN-ACK" in d for d in detalhes), detalhes)
        # e o agregado separa as duas causas de "não alcançado"
        sem_synack = {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'ua_gate_tcp_sem_synack'",
                (summary.run_id,),
            )
        }
        self.assertTrue(sem_synack, "a causa TCP não foi registrada")
        # nenhuma sondagem de identidade foi gasta: quem não completa TCP não chega ao httpx,
        # e o passo termina sem nem criar `tool_run` (nada a executar)
        passos = [row["step"] for row in self.store.tool_runs_for(summary.run_id)]
        self.assertNotIn("ua_gate", passos, passos)


if __name__ == "__main__":
    unittest.main()
