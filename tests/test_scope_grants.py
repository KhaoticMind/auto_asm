"""Faixa de escopo com PROCEDÊNCIA de autorização (regra: dado nunca amplia escopo).

Contexto real: uma faixa derivada do registro SPF do domínio (que lista *terceiros* que
enviam e-mail em nome dele) foi parar na lista de alvos de varredura. Não chegou a ser
varrida, mas ficou uma rodada inteira a um `--max-tier 2` de acontecer. A correção não é
uma nota de aviso no arquivo: é o código recusar faixa sem procedência.
"""

from __future__ import annotations

import unittest

from asm.scope import CidrGrant, Scope, ScopeError


class CidrGrantTest(unittest.TestCase):
    def test_aceita_string_legado_sem_procedencia(self) -> None:
        grant = CidrGrant.from_any("203.0.113.0/24")
        self.assertEqual(grant.range, "203.0.113.0/24")
        self.assertFalse(grant.authorized)

    def test_aceita_objeto_com_procedencia(self) -> None:
        grant = CidrGrant.from_any(
            {"range": "198.51.0.0/16", "authorized_by": "ROE 2026-001 item 2"}
        )
        self.assertTrue(grant.authorized)
        self.assertEqual(grant.as_dict()["authorized_by"], "ROE 2026-001 item 2")

    def test_normaliza_rede_e_rejeita_lixo(self) -> None:
        self.assertEqual(CidrGrant.from_any("10.0.0.5/24").range, "10.0.0.0/24")
        with self.assertRaises(ScopeError):
            CidrGrant.from_any("não-é-rede")
        with self.assertRaises(ScopeError):
            CidrGrant.from_any({"authorized_by": "x"})     # sem `range`
        with self.assertRaises(ScopeError):
            CidrGrant.from_any({"range": "10.0.0.0/8", "autorizado": "x"})  # chave errada


class ScanProvenanceTest(unittest.TestCase):
    def _scope(self, cidrs) -> Scope:
        return Scope(name="s", authorization_ref="ROE-1", domains=["x.com"], cidrs=cidrs)

    def test_faixa_sem_procedencia_nao_pode_ser_varrida(self) -> None:
        scope = self._scope(["203.0.113.0/24"])
        self.assertEqual(scope.unauthorized_cidrs(), ["203.0.113.0/24"])
        with self.assertRaises(ScopeError) as ctx:
            scope.assert_scan_provenance()
        message = str(ctx.exception)
        self.assertIn("203.0.113.0/24", message)
        self.assertIn("authorized_by", message)
        # a mensagem tem de dizer COMO corrigir, não só que está errado
        self.assertIn('"range"', message)
        self.assertIn("inventário, não alvo", message)

    def test_faixa_com_procedencia_passa(self) -> None:
        scope = self._scope([{"range": "203.0.113.0/24", "authorized_by": "ROE-1 item 3"}])
        self.assertEqual(scope.unauthorized_cidrs(), [])
        scope.assert_scan_provenance()  # não levanta

    def test_procedencia_entra_no_hash_do_escopo(self) -> None:
        """Autorizar outra coisa muda a definição — e isso tem de aparecer no snapshot."""
        a = self._scope([{"range": "203.0.113.0/24", "authorized_by": "ROE-1"}])
        b = self._scope([{"range": "203.0.113.0/24", "authorized_by": "ROE-2"}])
        self.assertNotEqual(a.hash(), b.hash())

    def test_round_trip_json(self) -> None:
        scope = self._scope(
            [{"range": "203.0.113.0/24", "authorized_by": "ROE-1", "note": "teste"}]
        )
        again = Scope.from_dict(scope.to_dict())
        self.assertEqual(again.grants[0].authorized_by, "ROE-1")
        self.assertEqual(again.grants[0].note, "teste")
        self.assertEqual(again.hash(), scope.hash())


class DeclaredBlocksTest(unittest.TestCase):
    def _scope(self, cidrs, **extra) -> Scope:
        return Scope(
            name="s", authorization_ref="ROE-1", domains=["x.com"], cidrs=cidrs, **extra
        )

    def test_dividide_em_blocos_retomaveis(self) -> None:
        scope = self._scope([{"range": "198.51.0.0/16", "authorized_by": "ROE-1"}])
        blocks, skipped = scope.declared_blocks(block_prefix=24, max_addresses=65536)
        self.assertEqual(skipped, [])
        self.assertEqual(len(blocks), 256)
        self.assertEqual(blocks[0][0], "198.51.0.0/24")
        self.assertEqual(len(blocks[0][1]), 256)
        self.assertEqual(sum(len(addrs) for _, addrs in blocks), 65536)

    def test_subdivisao_preserva_enderecos_validos_da_rede_original(self) -> None:
        import ipaddress
        for cidr in ("203.0.113.0/24", "203.0.113.128/26", "203.0.113.8/31", "203.0.113.9/32"):
            with self.subTest(cidr=cidr):
                scope = self._scope([{"range": cidr, "authorized_by": "ROE-1"}])
                blocks, skipped = scope.declared_blocks(block_prefix=27)
                actual = {address for _, addresses in blocks for address in addresses}
                expected = {str(address) for address in ipaddress.ip_network(cidr)}
                self.assertEqual(skipped, [])
                self.assertEqual(actual, expected)

    def test_prefixo_maior_que_a_faixa_nao_estoura(self) -> None:
        scope = self._scope([{"range": "203.0.113.128/30", "authorized_by": "ROE-1"}])
        blocks, _ = scope.declared_blocks(block_prefix=24)
        self.assertEqual(len(blocks), 1)                   # um /30 continua um bloco
        self.assertEqual(blocks[0][0], "203.0.113.128/30")
        self.assertEqual(len(blocks[0][1]), 4)

    def test_sem_teto_expande_tudo_e_com_teto_pula_com_motivo(self) -> None:
        """D49: `0` = sem teto (mede-se tudo em escopo); teto é decisão do operador."""
        scope = self._scope([{"range": "198.51.0.0/16", "authorized_by": "ROE-1"}])
        blocos, ignorados = scope.declared_blocks(max_addresses=0)     # sem teto
        self.assertEqual(ignorados, [])
        self.assertEqual(sum(len(a) for _b, a in blocos), 65536)
        blocos2, ignorados2 = scope.declared_blocks(max_addresses=1000)  # teto explícito
        self.assertEqual(blocos2, [])
        self.assertIn("teto de 1000", ignorados2[0][1])

    def test_faixa_grande_demais_e_pulada_COM_motivo(self) -> None:
        scope = self._scope([{"range": "10.0.0.0/8", "authorized_by": "ROE-1"}])
        blocks, skipped = scope.declared_blocks(max_addresses=65536)
        self.assertEqual(blocks, [])
        self.assertEqual(len(skipped), 1)
        self.assertIn("16777216", skipped[0][1])
        self.assertIn("nmap_sweep_max_addresses", skipped[0][1])

    def test_sem_procedencia_e_pulada_COM_motivo(self) -> None:
        scope = self._scope(["203.0.113.0/24"])
        blocks, skipped = scope.declared_blocks()
        self.assertEqual(blocks, [])
        self.assertIn("procedência", skipped[0][1])

    def test_ipv6_so_com_scan_ipv6(self) -> None:
        scope = self._scope([{"range": "2001:db8::/120", "authorized_by": "ROE-1"}])
        blocks, skipped = scope.declared_blocks(ipv6=False)
        self.assertEqual(blocks, [])
        self.assertIn("IPv6", skipped[0][1])
        blocks6, _ = scope.declared_blocks(ipv6=True, block_prefix=120)
        self.assertEqual(sum(len(a) for _, a in blocks6), 256)

    def test_exclusao_vale_para_a_varredura(self) -> None:
        scope = self._scope(
            [{"range": "203.0.113.0/24", "authorized_by": "ROE-1"}],
            exclude_cidrs=["203.0.113.0/25"],
        )
        blocks, _ = scope.declared_blocks()
        self.assertEqual(len(blocks), 1)
        enderecos = [int(a.rsplit(".", 1)[1]) for a in blocks[0][1]]
        self.assertEqual(len(enderecos), 128)          # .0-.127 excluídos
        self.assertEqual(min(enderecos), 128)
        self.assertEqual(max(enderecos), 255)


if __name__ == "__main__":
    unittest.main()


class GateTcpPorSocketTest(unittest.TestCase):
    """O gate de TCP é SOCKET (stdlib), não ferramenta: controle independente do que valida.

    Antes ele era o `naabu` e, numa rodada que só tinha o gate, o coletor procurava alvo no DNS
    da rodada (vazio), não invocava nada e concluía "controle não respondeu" — abortando toda
    varredura de porta (D70). Aqui o teste simula o socket: teste não abre conexão real (D17).
    """

    def setUp(self) -> None:
        from tests.helpers import Sandbox

        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _ctx(self, dry_run=False, controles=None, timeout=2):
        import logging

        from asm.collectors.base import CollectorContext
        from asm.runner import Runner

        cfg = self.sb.write_config(
            port_scan_control=controles or ["52.10.20.5:443", "52.10.20.6:8443"],
            tcp_gate_timeout_s=timeout,
        )
        scope = self.sb.scope("exemplo", tier_max=2,
                              cidrs=[{"range": "52.10.20.0/24", "authorized_by": "ROE"}])
        run_id = self.store.start_run(scope, 2, config_hash="t", status="running")
        runner = Runner(self.conn, cfg, scope, run_id, cfg.run_dir(run_id),
                        logger=logging.getLogger("asm"))
        return CollectorContext(cfg=cfg, scope=scope, store=self.store, runner=runner,
                                conn=self.conn, run_id=run_id, logger=logging.getLogger("asm"),
                                dry_run=dry_run)

    def test_controle_que_responde_libera_a_varredura(self) -> None:
        from unittest import mock

        from asm.health import check_tcp

        with mock.patch("asm.health.socket.create_connection") as socket_falso:
            socket_falso.return_value.__enter__.return_value = None
            saude = check_tcp(self._ctx())
        self.assertTrue(saude.ok, saude.reason)
        self.assertTrue(saude.checked)
        self.assertEqual(sorted(saude.controls_ok), ["52.10.20.5:443", "52.10.20.6:8443"])
        self.assertEqual(saude.controls_failed, [])
        # a porta vem do config (8443 é respeitado, não presumido como 443)
        # `create_connection` recebe a tupla (host, porta) como primeiro argumento
        chamadas = [c.args[0] for c in socket_falso.call_args_list]
        self.assertIn(("52.10.20.6", 8443), chamadas)   # 8443 do config, não 443 presumido

    def test_controle_morto_reprova_e_nao_varre(self) -> None:
        from unittest import mock

        from asm.health import check_tcp

        with mock.patch("asm.health.socket.create_connection", side_effect=OSError("recusado")):
            saude = check_tcp(self._ctx())
        self.assertFalse(saude.ok)
        self.assertTrue(saude.checked)
        self.assertEqual(sorted(saude.controls_failed), ["52.10.20.5:443", "52.10.20.6:8443"])
        self.assertIn("falso negativo do MEU caminho", saude.reason)

    def test_controle_fora_do_escopo_nao_e_provado_nem_recusado(self) -> None:
        from unittest import mock

        from asm.health import check_tcp

        with mock.patch("asm.health.socket.create_connection") as socket_falso:
            saude = check_tcp(self._ctx(controles=["198.51.100.7:443"]))
        self.assertTrue(saude.ok)
        self.assertFalse(saude.checked)
        self.assertIn("fora do escopo", saude.reason)
        socket_falso.assert_not_called()          # não se conecta fora do escopo


class GateTcpDryRunTest(unittest.TestCase):
    """`--dry-run` não pode reprovar o gate de TCP: em simulação nada é executado.

    Medido: o preview da varredura dizia "gate de TCP reprovado (caminho não provado)" com os
    três controles respondendo em 0,06 s — falso negativo do gate, no comando que existe
    justamente para prever a rodada.
    """

    def setUp(self) -> None:
        from tests.helpers import Sandbox

        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def test_simulacao_nao_reprova_o_gate(self) -> None:
        import logging

        from asm.collectors.base import CollectorContext
        from asm.health import check_tcp
        from asm.runner import Runner

        cfg = self.sb.write_config(port_scan_control=["52.10.20.5:443"])
        scope = self.sb.scope("exemplo", tier_max=2, cidrs=[{"range": "52.10.20.0/24", "authorized_by": "ROE"}])
        run_id = self.store.start_run(scope, 2, config_hash="t", status="running")
        runner = Runner(self.conn, cfg, scope, run_id, cfg.run_dir(run_id),
                        logger=logging.getLogger("asm"))
        ctx = CollectorContext(cfg=cfg, scope=scope, store=self.store, runner=runner,
                               conn=self.conn, run_id=run_id, logger=logging.getLogger("asm"),
                               dry_run=True)
        saude = check_tcp(ctx)
        self.assertTrue(saude.ok, saude.reason)
        self.assertFalse(saude.checked)
        self.assertIn("simulação", saude.reason)


if __name__ == "__main__":
    unittest.main()
