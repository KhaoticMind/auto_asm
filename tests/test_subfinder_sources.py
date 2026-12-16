"""Quais fontes o subfinder usa é parte da MEDIÇÃO, não detalhe de instalação.

O conjunto default tem ~40 fontes, mas as que exigem chave não devolvem nada sem chave — no
nosso parque quase tudo veio de UMA (`crtname`). Se a rodada não registrar quais provedores
têm chave, ligar uma chave nova apareceria no diff como "surgiram subdomínios", quando a
verdade é "mudou a fonte". E o valor da chave nunca é lido, registrado ou posto em `argv`.
"""

from __future__ import annotations

import json
import tempfile
import unittest

from asm.collectors.subfinder import SubfinderCollector
from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1

SEGREDO = "CHAVE-SUPER-SECRETA-1234567890"


class SubfinderSourcesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _provider_config(self, texto: str):
        caminho = self.sb.home / "provider-config.yaml"
        caminho.write_text(texto, encoding="utf-8")
        return caminho

    def test_le_as_duas_formas_de_lista(self) -> None:
        caminho = self._provider_config(
            f"# comentário\n"
            f"shodan: [{SEGREDO}]\n"
            f"censys: []\n"
            f"securitytrails:\n  - {SEGREDO}\n"
            f"virustotal: ''   # vazio com aspas\n"
        )
        self.assertEqual(
            SubfinderCollector._provedores_com_chave(caminho), ["securitytrails", "shodan"]
        )

    def test_arquivo_ausente_nao_quebra(self) -> None:
        self.assertEqual(
            SubfinderCollector._provedores_com_chave(self.sb.home / "nao-existe.yaml"), []
        )

    def test_rodada_registra_provedores_e_nunca_a_chave(self) -> None:
        caminho = self._provider_config(f"shodan: [{SEGREDO}]\n")
        self.cfg = self.sb.write_config(subfinder_provider_config=str(caminho))
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures({}, {})
        summary = run_scan(self.cfg, self.sb.scope(), self.store)

        valores = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key LIKE 'domain:%'",
                (summary.run_id,),
            )
        }
        self.assertIn("shodan", valores)                    # qual provedor tem chave
        self.assertTrue(
            any(v == "nenhum" or "shodan" in v for v in valores), valores
        )
        # INVARIANTE: o valor da chave não aparece em lugar nenhum do banco
        tudo = "\n".join(
            str(row[0])
            for row in self.conn.execute(
                "SELECT value FROM run_observations UNION SELECT argv_json FROM tool_runs"
            )
        )
        self.assertNotIn(SEGREDO, tudo)

    def test_conjunto_de_fontes_fica_registrado_na_rodada(self) -> None:
        """Ligar `-all` (ou fixar `-sources`) muda a cobertura: a rodada registra o quê."""
        from asm.config import DEFAULT_SUBFINDER_SOURCES

        for cfg, esperado in (
            ({}, ",".join(DEFAULT_SUBFINDER_SOURCES)),
            ({"subfinder_all": True, "subfinder_sources": []}, "todas (-all)"),
            ({"subfinder_sources": ["crtname", "crtsh"]}, "crtname,crtsh"),
        ):
            sb = Sandbox()
            try:
                conn, store = sb.open_db()
                c = sb.write_config(**cfg)
                subs, dns = run_fixtures_v1()
                sb.write_fixtures(subs, dns)
                sb.write_web_fixtures({}, {})
                s = run_scan(c, sb.scope(), store)
                valores = {
                    row["value"]
                    for row in conn.execute(
                        "SELECT value FROM run_observations WHERE run_id = ? "
                        "AND attribute = 'subfinder_fontes_solicitadas'",
                        (s.run_id,),
                    )
                }
                self.assertEqual(valores, {esperado}, cfg)
            finally:
                sb.cleanup()

    def test_pc_entra_no_argv_como_caminho_e_a_chave_fica_fora(self) -> None:
        caminho = self._provider_config(f"shodan: [{SEGREDO}]\n")
        self.cfg = self.sb.write_config(subfinder_provider_config=str(caminho))
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures({}, {})
        summary = run_scan(self.cfg, self.sb.scope(), self.store)
        argv = json.loads(
            next(
                row["argv_json"]
                for row in self.store.tool_runs_for(summary.run_id)
                if row["step"] == "subfinder"
            )
        )
        self.assertEqual(argv[argv.index("-pc") + 1], str(caminho))
        self.assertNotIn(SEGREDO, " ".join(argv))


class FontePolicyTest(unittest.TestCase):
    """A lista de fontes é POLÍTICA do projeto — não o default da versão do subfinder."""

    def test_default_solicita_todas_as_fontes(self) -> None:
        from asm.config import DEFAULT_SUBFINDER_SOURCES, Config

        cfg = Config(home=".")
        self.assertEqual(list(cfg.subfinder_sources), [])
        self.assertTrue(cfg.subfinder_all)
        # A lista curada continua disponível como política opcional.
        for fonte in ("waybackarchive", "commoncrawl", "rapiddns", "crtname"):
            self.assertIn(fonte, DEFAULT_SUBFINDER_SOURCES)

    def test_all_com_lista_e_erro_de_ambiguidade(self) -> None:
        from asm.config import Config, ConfigError

        with tempfile.TemporaryDirectory() as home:
            with self.assertRaises(ConfigError) as ctx:
                Config.load(home=home, overrides={"subfinder_all": True, "subfinder_sources": ["crtname"]})
            self.assertIn("duas políticas", str(ctx.exception))
            cfg = Config.load(
                home=home, overrides={"subfinder_all": True, "subfinder_sources": ""}
            )
            self.assertTrue(cfg.subfinder_all)
            self.assertEqual(cfg.subfinder_sources, [])

    def test_set_entrega_string_e_a_coagicao_evita_letra_por_letra(self) -> None:
        """`--set subfinder_sources=a,b` era string: `",".join` virava 'a,,,b'... letra a letra."""
        from asm.config import Config

        with tempfile.TemporaryDirectory() as home:
            cfg = Config.load(home=home, overrides={"subfinder_all": False, "subfinder_sources": "crtname,crtsh"})
            self.assertEqual(cfg.subfinder_sources, ["crtname", "crtsh"])
            cfg2 = Config.load(home=home, overrides={"dnsx_types": "a,aaaa"})
            self.assertEqual(cfg2.dnsx_types, ["a", "aaaa"])


if __name__ == "__main__":
    unittest.main()
