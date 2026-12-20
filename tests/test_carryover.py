"""Carry-over entre rodadas (`asm/carryover.py`): memória de candidatos,
medição sempre fresca, aposentadoria por DIAS.

Regra de ouro testada aqui: a memória SEMEIA para re-medição — nunca copia
fato vivo (proibido: fabricaria falso positivo); aposentadoria exige medição
negativa posterior + janela em dias; nada apaga histórico; escopo/exclusões
valem no momento da semente (§6.21).
"""

from __future__ import annotations

import logging
import unittest
from datetime import datetime, timedelta, timezone

from asm.carryover import seed_endpoints, seed_hosts, seed_ips, seed_services
from asm.config import ConfigError
from tests.helpers import Sandbox

_LOG = logging.getLogger("carryover-test")
_CIDR = {"range": "52.10.20.0/26", "authorized_by": "ROE-TESTE-001"}


def _z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class CarryoverTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.scope = self.sb.scope(domains=["exemplo.com"])
        self.conn, self.store = self.sb.open_db()
        self.agora = datetime.now(timezone.utc)

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _run(self, days_ago: int = 0) -> int:
        rid = self.store.start_run(self.scope, 1, config_hash="t", status="done")
        ts = _z(self.agora - timedelta(days=days_ago))
        self.conn.execute(
            "UPDATE runs SET started_at = ?, finished_at = ? WHERE id = ?", (ts, ts, rid))
        self.conn.commit()
        return rid

    def _obs(self, run: int, key: str, etype: str, attr: str, value: str) -> None:
        self.store.observe(run, key, etype, attr, value, label=key.split(":", 1)[1])

    def _source_de(self, run: int, key: str) -> str | None:
        row = self.conn.execute(
            "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
            "AND attribute = 'source'", (run, key)).fetchone()
        return row[0] if row else None

    # ------------------------------------------------------------ hosts

    def test_host_que_passivo_esqueceu_e_remedido(self) -> None:
        a = self._run(5)
        self._obs(a, "host:viva.exemplo.com", "host", "dns_status", "NOERROR")
        self._obs(a, "host:morta.exemplo.com", "host", "dns_status", "no_answer")
        b = self._run(0)
        saida = seed_hosts(self.store, b, self.scope, self.cfg, _LOG)
        self.assertEqual(saida["seeded"], 1)
        self.assertEqual(saida["retired"], 0)
        # procedência explícita: não finge que a fonte passiva trouxe
        self.assertEqual(self._source_de(b, "host:viva.exemplo.com"), "carryover:run-%d" % a)
        self.assertIsNone(self._source_de(b, "host:morta.exemplo.com"))
        # estatística registrada na rodada (relatório/SQL reconferem)
        stats = self.store.run_stats(b)["carryover"]
        self.assertEqual(stats.get("hosts_seeded"), "1")

    def test_descoberto_nesta_rodada_nao_e_semeado(self) -> None:
        a = self._run(5)
        self._obs(a, "host:viva.exemplo.com", "host", "dns_status", "NOERROR")
        b = self._run(0)
        self._obs(b, "host:viva.exemplo.com", "host", "dns_status", "NOERROR")  # passivo trouxe de volta
        saida = seed_hosts(self.store, b, self.scope, self.cfg, _LOG)
        self.assertEqual(saida["seeded"], 0)
        self.assertIsNone(self._source_de(b, "host:viva.exemplo.com"))

    def test_aposentadoria_exige_morto_e_dias(self) -> None:
        self.cfg.carryover_max_dead_days = 30
        a = self._run(40)   # vida há 40 dias
        self._obs(a, "host:viva.exemplo.com", "host", "dns_status", "NOERROR")
        c = self._run(0)
        # sem medição negativa: parado não aposenta no escuro — re-mede
        saida = seed_hosts(self.store, c, self.scope, self.cfg, _LOG)
        self.assertEqual((saida["seeded"], saida["retired"]), (1, 0))
        # morte medida DEPOIS da vida + janela estourada: aposenta
        d = self._run(0)
        self._obs(d, "host:viva.exemplo.com", "host", "dns_status", "no_answer")
        e = self._run(0)
        saida2 = seed_hosts(self.store, e, self.scope, self.cfg, _LOG)
        self.assertEqual((saida2["seeded"], saida2["retired"]), (0, 1))
        # janela maior: a decisão de aposentar é do operador, volta a ser semeado
        self.cfg.carryover_max_dead_days = 90
        saida3 = seed_hosts(self.store, e, self.scope, self.cfg, _LOG)
        self.assertEqual((saida3["seeded"], saida3["retired"]), (1, 0))

    def test_aposentadoria_com_vida_e_morte_antigas(self) -> None:
        self.cfg.carryover_max_dead_days = 30
        a = self._run(60)  # vida há 60 dias
        self._obs(a, "host:zebra.exemplo.com", "host", "dns_status", "NOERROR")
        b = self._run(40)  # morte medida há 40 dias (depois da vida)
        self._obs(b, "host:zebra.exemplo.com", "host", "dns_status", "no_answer")
        c = self._run(0)
        saida = seed_hosts(self.store, c, self.scope, self.cfg, _LOG)
        self.assertEqual((saida["seeded"], saida["retired"]), (0, 1))
        # janela maior: volta a ser semeado (a decisão é do operador)
        self.cfg.carryover_max_dead_days = 90
        saida2 = seed_hosts(self.store, c, self.scope, self.cfg, _LOG)
        self.assertEqual((saida2["seeded"], saida2["retired"]), (1, 0))

    def test_exclusao_e_escopo_valem_na_semente(self) -> None:
        scope = self.sb.scope(domains=["exemplo.com"], exclude_hosts=["viva.exemplo.com"])
        a = self._run(5)
        self._obs(a, "host:viva.exemplo.com", "host", "dns_status", "NOERROR")
        self._obs(a, "host:de-outro-scope.ex", "host", "dns_status", "NOERROR")
        b = self._run(0)
        saida = seed_hosts(self.store, b, scope, self.cfg, _LOG)
        self.assertEqual(saida["seeded"], 0)  # excluída + fora de escopo

    def test_dry_run_nao_escreve(self) -> None:
        a = self._run(5)
        self._obs(a, "host:viva.exemplo.com", "host", "dns_status", "NOERROR")
        b = self._run(0)
        saida = seed_hosts(self.store, b, self.scope, self.cfg, _LOG, dry_run=True)
        self.assertEqual(saida["seeded"], 1)
        self.assertIsNone(self._source_de(b, "host:viva.exemplo.com"))

    # ------------------------------------------------------------ endpoints

    def test_endpoints_so_superficie_viva_de_host_vivo(self) -> None:
        a = self._run(5)
        self._obs(a, "host:viva.exemplo.com", "host", "dns_status", "NOERROR")
        self._obs(a, "host:morto-never.exemplo.com", "host", "dns_status", "no_answer")
        for key, kind in (
            ("endpoint:viva.exemplo.com/api/x", "api"),
            ("endpoint:viva.exemplo.com/velho", "aplicacao"),
            ("endpoint:viva.exemplo.com/pegadinha", "catch_all"),
            ("endpoint:viva.exemplo.com/parado", "estatico"),
            ("endpoint:morto-never.exemplo.com/api/y", "api"),
        ):
            self._obs(a, key, "endpoint", "endpoint_kind", kind)
        self._obs(a, "endpoint:viva.exemplo.com/futuro", "endpoint", "historico", "sim")
        b = self._run(0)
        self._obs(b, "host:viva.exemplo.com", "host", "dns_status", "NOERROR")  # vivo agora
        saida = seed_endpoints(self.store, b, self.scope, self.cfg, _LOG)
        # api + velho (host vivo); catch_all/estatico/histórico/host morto fora
        self.assertEqual(saida["seeded"], 2)
        self.assertEqual(self._source_de(b, "endpoint:viva.exemplo.com/api/x"),
                         "carryover:run-%d" % a)
        self.assertIsNone(self._source_de(b, "endpoint:viva.exemplo.com/pegadinha"))
        self.assertIsNone(self._source_de(b, "endpoint:morto-never.exemplo.com/api/y"))

    def test_endpoint_aposenta_com_404_velho(self) -> None:
        self.cfg.carryover_max_dead_days = 30
        a = self._run(40)
        self._obs(a, "host:viva.exemplo.com", "host", "dns_status", "NOERROR")
        self._obs(a, "endpoint:viva.exemplo.com/sumiu", "endpoint", "endpoint_kind", "aplicacao")
        self._obs(a, "endpoint:viva.exemplo.com/sumiu", "endpoint", "http_status", "404")
        b = self._run(0)
        self._obs(b, "host:viva.exemplo.com", "host", "dns_status", "NOERROR")
        saida = seed_endpoints(self.store, b, self.scope, self.cfg, _LOG)
        self.assertEqual((saida["seeded"], saida["retired"]), (0, 1))
        self.cfg.carryover_max_dead_days = 90
        saida2 = seed_endpoints(self.store, b, self.scope, self.cfg, _LOG)
        self.assertEqual((saida2["seeded"], saida2["retired"]), (1, 0))

    def test_endpoints_sem_host_vivo_nada_semeia(self) -> None:
        a = self._run(5)
        self._obs(a, "host:viva.exemplo.com", "host", "dns_status", "NOERROR")
        self._obs(a, "endpoint:viva.exemplo.com/api/x", "endpoint", "endpoint_kind", "api")
        b = self._run(0)  # dnsx desta rodada ainda não mediu ninguém
        saida = seed_endpoints(self.store, b, self.scope, self.cfg, _LOG)
        self.assertEqual(saida["seeded"], 0)

    # ------------------------------------------------------------ ips (Entrega 2)

    def _scope_cidr(self):
        return self.sb.scope(domains=["exemplo.com"], cidrs=[_CIDR])

    def _cfg_observed(self):
        self.cfg.ptr_lookup_enabled = True
        self.cfg.ptr_lookup_mode = "observed"
        return self.cfg

    def test_ips_com_reverso_e_remedidos_e_fora_de_cidr_fica_fora(self) -> None:
        self._cfg_observed()
        scope = self._scope_cidr()
        a = self._run(5)
        self._obs(a, "ip:52.10.20.5", "ip", "ptr", "nome.exemplo.com")
        self._obs(a, "ip:52.10.21.5", "ip", "ptr", "fora.exemplo.com")  # fora do CIDR
        b = self._run(0)
        self._obs(b, "host:algo.exemplo.com", "host", "a", "52.10.20.6")  # conhecido agora
        self._obs(a, "ip:52.10.20.6", "ip", "ptr", "outro.exemplo.com")
        saida = seed_ips(self.store, b, scope, self.cfg, _LOG)
        self.assertEqual(saida["seeded"], 1)
        self.assertEqual(self._source_de(b, "ip:52.10.20.5"), "carryover:run-%d" % a)
        self.assertIsNone(self._source_de(b, "ip:52.10.20.6"))  # já conhecido nesta rodada
        self.assertEqual(self.store.run_stats(b)["carryover"].get("ips_seeded"), "1")

    def test_ips_aposenta_com_exercicio_sem_reverso_e_janela(self) -> None:
        self._cfg_observed()
        self.cfg.carryover_max_dead_days = 30
        scope = self._scope_cidr()
        a = self._run(40)
        self._obs(a, "ip:52.10.20.5", "ip", "ptr", "nome.exemplo.com")
        d = self._run(0)  # ptr_lookup exercido (outro IP respondeu), este IP silente
        self._obs(d, "ip:52.10.20.6", "ip", "ptr", "outro.exemplo.com")
        e = self._run(0)
        saida = seed_ips(self.store, e, scope, self.cfg, _LOG)
        self.assertEqual((saida["seeded"], saida["retired"]), (1, 1))  # .6 semeia, .5 aposenta
        self.cfg.carryover_max_dead_days = 90
        saida2 = seed_ips(self.store, e, scope, self.cfg, _LOG)
        self.assertEqual(saida2["retired"], 0)

    def test_ips_modo_declared_nao_semeia(self) -> None:
        self.cfg.ptr_lookup_enabled = True
        self.cfg.ptr_lookup_mode = "declared"  # espaço inteiro já é varrido por bloco
        a = self._run(5)
        self._obs(a, "ip:52.10.20.5", "ip", "ptr", "nome.exemplo.com")
        b = self._run(0)
        self.assertEqual(seed_ips(self.store, b, self._scope_cidr(), self.cfg, _LOG)["seeded"], 0)

    def test_ptr_lookup_alvos_incluem_carryover(self) -> None:
        from types import SimpleNamespace

        from asm.collectors.ptr_lookup import PtrLookupCollector

        self._cfg_observed()
        self.cfg.ptr_lookup_observed_runs = 0  # janela zerada: só a marca de carry-over traz o IP
        scope = self._scope_cidr()
        a = self._run(5)
        self._obs(a, "ip:52.10.20.5", "ip", "ptr", "nome.exemplo.com")
        b = self._run(0)
        seed_ips(self.store, b, scope, self.cfg, _LOG)
        ctx = SimpleNamespace(store=self.store, scope=scope, run_id=b,
                              cfg=self.cfg, logger=_LOG)
        self.assertIn("52.10.20.5", PtrLookupCollector()._alvos_observados(ctx))

    # ------------------------------------------------------------ services (Entrega 2)

    def test_services_abertos_voltam_para_fila_do_nmap(self) -> None:
        from types import SimpleNamespace

        from asm.collectors.nmap import NmapCollector

        scope = self._scope_cidr()
        a = self._run(5)
        self._obs(a, "service:52.10.20.5:443/tcp", "service", "state", "open")
        self._obs(a, "service:52.10.20.6:445/tcp", "service", "state", "open")
        self._obs(a, "service:52.10.21.5:443/tcp", "service", "state", "open")  # fora do CIDR
        b = self._run(0)
        self._obs(b, "service:52.10.20.5:443/tcp", "service", "state", "open")  # já aberta agora
        saida = seed_services(self.store, b, scope, self.cfg, _LOG)
        self.assertEqual(saida["seeded"], 1)
        self.assertEqual(self._source_de(b, "service:52.10.20.6:445/tcp"),
                         "carryover:run-%d" % a)
        ctx = SimpleNamespace(store=self.store, scope=scope, run_id=b,
                              cfg=self.cfg, logger=_LOG)
        self.assertIn(("52.10.20.6", 445), NmapCollector().services(ctx))

    def test_services_aposenta_com_resonda_negativa_e_janela(self) -> None:
        self.cfg.carryover_max_dead_days = 30
        scope = self._scope_cidr()
        a = self._run(40)
        self._obs(a, "service:52.10.20.5:443/tcp", "service", "state", "open")
        d = self._run(0)  # re-sonda posterior, sem abertura
        self._obs(d, "service:52.10.20.5:443/tcp", "service", "nmap_identify_attempt", "443")
        e = self._run(0)
        saida = seed_services(self.store, e, scope, self.cfg, _LOG)
        self.assertEqual((saida["seeded"], saida["retired"]), (0, 1))
        self.cfg.carryover_max_dead_days = 90
        self.assertEqual(seed_services(self.store, e, scope, self.cfg, _LOG)["retired"], 0)

    def test_services_sem_resonda_negativa_nao_aposenta(self) -> None:
        self.cfg.carryover_max_dead_days = 30
        a = self._run(40)
        self._obs(a, "service:52.10.20.5:443/tcp", "service", "state", "open")
        b = self._run(0)
        saida = seed_services(self.store, b, self._scope_cidr(), self.cfg, _LOG)
        self.assertEqual((saida["seeded"], saida["retired"]), (1, 0))

    def test_services_dry_run_nao_escreve(self) -> None:
        a = self._run(5)
        self._obs(a, "service:52.10.20.5:443/tcp", "service", "state", "open")
        b = self._run(0)
        saida = seed_services(self.store, b, self._scope_cidr(), self.cfg, _LOG, dry_run=True)
        self.assertEqual(saida["seeded"], 1)
        self.assertIsNone(self._source_de(b, "service:52.10.20.5:443/tcp"))

    # ------------------------------------------------------------ config

    def test_validacao_carryover(self) -> None:
        cfg = self.sb.write_config()
        self.assertTrue(cfg.carryover_enabled)
        self.assertEqual(cfg.carryover_max_dead_days, 30)
        self.assertEqual(cfg.carryover_layers, "hosts,endpoints,ips,services")
        cfg.carryover_layers = "hosts,x"
        with self.assertRaises(ConfigError):
            cfg.validate()
        cfg.carryover_layers = "hosts,endpoints,ips,services"
        cfg.validate()
        cfg.carryover_max_dead_days = -1
        with self.assertRaises(ConfigError):
            cfg.validate()


if __name__ == "__main__":
    unittest.main()