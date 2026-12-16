"""Fila de identificação pendente: serviço achado e NÃO identificado volta a ser tentado.

Caso real: `203.0.113.166:445` respondeu `syn-ack` na varredura (rodada 16) e nunca mais —
nem `product` nem `version`. Como a varredura por bloco não re-sonda o bloco dentro da janela
de reuso (7 dias), sem esta fila ninguém tentaria de novo por uma semana.
"""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1


class IdentifyQueueTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _run(self, run_id_anterior=None):
        cfg = self.sb.write_config(endpoint_discovery_mode="off")
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures({}, {})
        scope = self.sb.scope("exemplo", tier_max=2,
                              cidrs=[{"range": "52.10.20.0/26", "authorized_by": "ROE"}])
        return run_scan(cfg, scope, self.store, resume_run_id=run_id_anterior)

    def _fila(self, run_id: int) -> list[tuple[str, int]]:
        return self.store.services_nao_identificados(run_id, days=7)

    def test_servico_sem_produto_entra_na_fila_e_com_produto_nao(self) -> None:
        run = self._run()
        # serviço aberto SEM product (o caso do 445) e outro COM product/version
        self.store.observe_many(run.run_id, [("service:52.10.20.5:445/tcp", "service", "52.10.20.5:445/tcp", "state", "open")])
        self.store.observe_many(run.run_id, [("service:52.10.20.6:443/tcp", "service", "52.10.20.6:443/tcp", "state", "open")])
        self.store.observe_many(run.run_id, [("service:52.10.20.6:443/tcp", "service", "52.10.20.6:443/tcp", "product", "nginx")])
        self.conn.commit()
        fila = self._fila(run.run_id)
        self.assertIn(("52.10.20.5", 445), fila)
        self.assertNotIn(("52.10.20.6", 443), fila)      # já identificado

    def test_tentativa_em_outra_rodada_tira_da_fila(self) -> None:
        """Marcador `nmap_identify_attempt` evita retentar a cada rodada."""
        run = self._run()
        self.store.observe_many(run.run_id, [("service:52.10.20.5:445/tcp", "service", "52.10.20.5:445/tcp", "state", "open")])
        self.conn.commit()
        self.assertIn(("52.10.20.5", 445), self._fila(run.run_id))     # sem tentativa ainda
        # simula a tentativa (marcador em OUTRA rodada)
        outro = self.store.start_run(self.sb.scope("outro"), 2, config_hash="x", status="done")
        self.store.observe_many(outro, [("service:52.10.20.5:445/tcp", "service", "52.10.20.5:445/tcp", "nmap_identify_attempt", "445")])
        self.conn.commit()
        self.assertNotIn(("52.10.20.5", 445), self._fila(run.run_id))

    def test_janela_expirada_nao_volta_para_a_fila(self) -> None:
        run = self._run()
        self.store.observe_many(run.run_id, [("service:52.10.20.5:445/tcp", "service", "52.10.20.5:445/tcp", "state", "open")])
        self.conn.commit()
        self.assertEqual(self.store.services_nao_identificados(run.run_id, days=0), [])

    def test_fila_historica_respeita_rede_da_rodada(self) -> None:
        from asm.collectors.nmap import NmapCollector
        scope = self.sb.scope("recorte", domains=[], tier_max=2,
                              cidrs=[{"range": "52.10.20.0/26", "authorized_by": "ROE"}])
        store = Mock()
        store.services_for_run.return_value = []
        store.services_nao_identificados.return_value = [("52.10.20.5", 443), ("52.10.21.5", 443)]
        ctx = SimpleNamespace(store=store, scope=scope, run_id=1,
                              cfg=self.sb.write_config(), logger=Mock())
        self.assertEqual(NmapCollector().services(ctx), [("52.10.20.5", 443)])

    def test_etapa_nao_falha_quando_nao_ha_fila_pendente(self) -> None:
        """Sem pendente — o caso comum — a etapa não pode estourar `AttributeError`.

        `self._pendentes` era atribuído só DENTRO do `if pendentes:` e lido no fim do
        `run()`: a etapa se reportava falha exatamente quando não havia nada na fila.
        Descoberto em rodada real (retomada da 16): o dado já estava gravado, mas o passo
        saía como `falhou`.
        """
        run = self._run()
        # serviço aberto COM identificação completa: não entra na fila
        self.store.observe_many(
            run.run_id,
            [
                ("service:52.10.20.6:443/tcp", "service", "52.10.20.6:443/tcp", "state", "open"),
                ("service:52.10.20.6:443/tcp", "service", "52.10.20.6:443/tcp", "product", "nginx"),
            ],
        )
        self.conn.commit()
        self.assertEqual(self.store.services_nao_identificados(run.run_id, days=7), [])

        segunda = self._run(run_id_anterior=run.run_id)
        passos = {passo["step"]: passo for passo in segunda.steps}
        self.assertEqual(passos["nmap"]["status"], "ok", passos["nmap"])


if __name__ == "__main__":
    unittest.main()
