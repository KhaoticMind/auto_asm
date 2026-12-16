"""A janela de reuso compara a POLÍTICA da rodada que gravou o marcador (D80).

Caso medido (e que bloqueava a segunda passada `ampliado`): o catálogo `ampliado`
(1.073 portas) **pularia todos os blocos** que a passada `core,moderno` (241) já marcou,
porque o marcador `nmap_sweep_block_done_v2` guardava só o bloco. O relatório diria
"nenhuma porta nova" quando a verdade seria "as 800 portas não foram varridas" —
falso negativo silencioso, o erro nº 1 que este projeto existe para não cometer.

Estes testes exercitam o MECANISMO (base) pelos três coletores que têm janela entre
rodadas: `nmap_sweep`, `ptr_lookup` e `nuclei`.
"""

from __future__ import annotations

import unittest
from types import SimpleNamespace

from asm.collectors.nmap_sweep import NmapSweepCollector
from asm.collectors.nuclei import NucleiCollector
from asm.collectors.ptr_lookup import PtrLookupCollector
from asm.portcatalog import resolve
from tests.helpers import Sandbox


class ReusePolicyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    # ------------------------------------------------------------------ helpers

    def _rodada(self, politica: dict[str, str], marcador: str, valores: list[str]) -> int:
        """Rodada passada que registrou uma política e marcou valores como cobertos."""
        run_id = self.store.start_run(self.sb.scope("exemplo"), tier_max=2)
        observacoes = [
            ("domain:example.com", "domain", "example.com", attr, valor)
            for attr, valor in politica.items()
        ]
        observacoes.append(("domain:example.com", "domain", "example.com", "vantage", "teste"))
        observacoes += [
            (f"ipnet:{valor}", "ip_network", valor, marcador, valor) for valor in valores
        ]
        self.store.observe_many(run_id, observacoes)
        self.conn.commit()
        return run_id

    def _agora(self, cfg) -> SimpleNamespace:
        run_id = self.store.start_run(self.sb.scope("exemplo"), tier_max=2)
        self.store.observe(run_id, "domain:example.com", "domain", "vantage", "teste")
        return SimpleNamespace(cfg=cfg, store=self.store, conn=self.conn, run_id=run_id)

    # ------------------------------------------------------------------ varredura

    def test_catalogo_igual_reusa_o_bloco(self) -> None:
        self._rodada(
            {"nmap_sweep_ports": "241", "nmap_sweep_timing": "-T3"},
            "nmap_sweep_block_done_v2",
            ["198.51.100.0/27", "198.51.100.32/27"],
        )
        cfg = self.sb.write_config(nmap_sweep_ports="core,moderno")
        col = NmapSweepCollector()
        col._portas = resolve(cfg.nmap_sweep_ports)      # como o `run()` faz
        self.assertEqual(len(col._blocos_ja_feitos(self._agora(cfg))), 2)

    def test_marcador_antigo_nao_prova_cobertura_corrigida(self) -> None:
        self._rodada({"nmap_sweep_ports": "241"}, "nmap_sweep_block_done", ["52.10.20.0/27"])
        cfg = self.sb.write_config(nmap_sweep_ports="core,moderno")
        col = NmapSweepCollector()
        col._portas = resolve(cfg.nmap_sweep_ports)
        self.assertEqual(col._blocos_ja_feitos(self._agora(cfg)), set())

    def test_mesmo_bloco_em_outro_escopo_nao_e_reusado(self) -> None:
        self._rodada({"nmap_sweep_ports": "241"}, "nmap_sweep_block_done_v2", ["52.10.20.0/27"])
        cfg = self.sb.write_config(nmap_sweep_ports="core,moderno")
        col = NmapSweepCollector()
        col._portas = resolve(cfg.nmap_sweep_ports)
        ctx = self._agora(cfg)
        other = self.sb.scope("outro", cidrs=[{"range": "52.10.20.0/24", "authorized_by": "ROE"}])
        ctx.run_id = self.store.start_run(other, tier_max=2)
        self.assertEqual(col._blocos_ja_feitos(ctx), set())

    def test_mesmo_escopo_em_outro_vantage_nao_e_reusado(self) -> None:
        self._rodada({"nmap_sweep_ports": "241"}, "nmap_sweep_block_done_v2", ["52.10.20.0/27"])
        cfg = self.sb.write_config(nmap_sweep_ports="core,moderno")
        col = NmapSweepCollector()
        col._portas = resolve(cfg.nmap_sweep_ports)
        run_id = self.store.start_run(self.sb.scope("exemplo"), tier_max=2)
        self.store.observe(run_id, "domain:example.com", "domain", "vantage", "outra-rede")
        ctx = SimpleNamespace(cfg=cfg, store=self.store, conn=self.conn, run_id=run_id)
        self.assertEqual(col._blocos_ja_feitos(ctx), set())

    def test_catalogo_maior_remede_o_bloco(self) -> None:
        """O caso que importa: passar para `ampliado` NÃO pode pular o que foi varrido a 241."""
        self._rodada(
            {"nmap_sweep_ports": "241", "nmap_sweep_timing": "-T3"},
            "nmap_sweep_block_done_v2",
            ["198.51.100.0/27", "198.51.100.32/27"],
        )
        cfg = self.sb.write_config(nmap_sweep_ports="core,moderno,ampliado")
        col = NmapSweepCollector()
        col._portas = resolve(cfg.nmap_sweep_ports)
        self.assertNotEqual(len(col._portas), 241)       # o catálogo realmente mudou
        self.assertEqual(col._blocos_ja_feitos(self._agora(cfg)), set())

    # ------------------------------------------------------------------ PTR

    def test_ptr_remede_bloco_de_outro_modo(self) -> None:
        self._rodada(
            {"ptr_lookup_mode": "observed"},
            "ptr_lookup_block_done_v2",
            ["198.51.100.0/24"],
        )
        cfg = self.sb.write_config(ptr_lookup_mode="declared")
        col = PtrLookupCollector()
        self.assertEqual(col._blocos_ja_feitos(self._agora(cfg)), set())

    def test_ptr_reusa_bloco_do_mesmo_modo(self) -> None:
        base = self.sb.write_config()
        self._rodada(
            {
                # nomes das OBSERVAÇÕES, como a rodada registra (`policy_fields` mapeia
                # `ptr_lookup_verifica` -> cfg `ptr_lookup_verify`)
                "ptr_lookup_mode": "declared",
                "ptr_lookup_verifica": ("true" if base.ptr_lookup_verify else "false"),
                "ptr_lookup_promove": ("true" if base.ptr_lookup_promote else "false"),
                "ptr_lookup_block_prefix": str(base.ptr_lookup_block_prefix),
            },
            "ptr_lookup_block_done_v2",
            ["198.51.100.0/24"],
        )
        cfg = self.sb.write_config(ptr_lookup_mode="declared")
        col = PtrLookupCollector()
        self.assertEqual(col._blocos_ja_feitos(self._agora(cfg)), {"198.51.100.0/24"})

    def test_ptr_remede_bloco_quando_a_verificacao_muda(self) -> None:
        """Ida e volta é POLÍTICA: mudá-la muda o veredito, então a janela tem de invalidar.

        Este teste cobre um bug latente: `policy_attrs` usa o nome da OBSERVAÇÃO
        (`ptr_lookup_verifica`) e o campo de config é outro (`ptr_lookup_verify`) — sem o
        mapa `policy_fields` o knob era silenciosamente ignorado na comparação.
        """
        base = self.sb.write_config()
        self._rodada(
            {
                "ptr_lookup_mode": "declared",
                "ptr_lookup_verifica": ("false" if base.ptr_lookup_verify else "true"),
                "ptr_lookup_promove": ("true" if base.ptr_lookup_promote else "false"),
                "ptr_lookup_block_prefix": str(base.ptr_lookup_block_prefix),
            },
            "ptr_lookup_block_done_v2",
            ["198.51.100.0/24"],
        )
        cfg = self.sb.write_config(ptr_lookup_mode="declared")
        col = PtrLookupCollector()
        self.assertEqual(col._blocos_ja_feitos(self._agora(cfg)), set())

    # ------------------------------------------------------------------ nuclei

    def test_nuclei_nao_reusa_entre_modos(self) -> None:
        self._rodada(
            {"nuclei_mode": "product"},
            "nuclei_probed",
            ["https://www.example.com/"],
        )
        cfg = self.sb.write_config(nuclei_mode="findings")
        col = NucleiCollector()
        self.assertEqual(
            col.reuse_markers(self._agora(cfg), "nuclei_probed", 7), set()
        )
