"""Testes de configuração de rede/resolver (o que fez a rodada real falhar)."""

from __future__ import annotations

import tempfile
import unittest
import unittest.mock
from pathlib import Path

from asm.config import _with_port, system_resolvers, system_resolvers_with_port


class ResolverTest(unittest.TestCase):
    def test_system_resolvers_parses_resolv_conf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "resolv.conf"
            path.write_text(
                "# comentário\n"
                "search corp.local\n"
                "nameserver 10.0.0.53\n"
                "nameserver 2001:db8::53\n"
                "nameserver 0.0.0.0\n"
                "options edns0\n",
                encoding="utf-8",
            )
            self.assertEqual(system_resolvers(str(path)), ["10.0.0.53", "2001:db8::53"])
            self.assertEqual(
                system_resolvers_with_port(str(path)),
                ["10.0.0.53:53", "[2001:db8::53]:53"],
            )

    def test_missing_resolv_conf_is_not_fatal(self) -> None:
        self.assertEqual(system_resolvers("/caminho/que/nao/existe"), [])

    def test_port_normalization(self) -> None:
        self.assertEqual(_with_port("10.0.0.1"), "10.0.0.1:53")
        self.assertEqual(_with_port("10.0.0.1:5353"), "10.0.0.1:5353")
        self.assertEqual(_with_port("::1"), "[::1]:53")
        self.assertEqual(_with_port("[::1]:5353"), "[::1]:5353")

    def test_effective_resolvers_prefers_config(self) -> None:
        from asm.config import Config

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config.load(home=tmp, overrides={"dnsx_resolvers": "10.1.1.1:53, 10.1.1.2:53"})
            resolvers, source = cfg.effective_resolvers()
            self.assertEqual(resolvers, ["10.1.1.1:53", "10.1.1.2:53"])
            self.assertEqual(source, "config")

    def test_effective_resolvers_blocks_public_by_default(self) -> None:
        from asm.config import Config

        with tempfile.TemporaryDirectory() as tmp:
            # sem dnsx_resolvers e sem /etc/resolv.conf válido => indisponível
            cfg = Config.load(home=tmp, overrides={"dnsx_resolvers": ""})
            with unittest.mock.patch("asm.config.system_resolvers_with_port", return_value=[]):
                resolvers, source = cfg.effective_resolvers()
                self.assertEqual(resolvers, [])
                self.assertIn("indisponível", source)
                self.assertIn("--allow-public-resolvers", source)

    def test_effective_resolvers_allows_public_when_flag_set(self) -> None:
        from asm.config import Config

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config.load(
                home=tmp, overrides={"dnsx_resolvers": "", "allow_public_dns_resolvers": True}
            )
            with unittest.mock.patch("asm.config.system_resolvers_with_port", return_value=[]):
                resolvers, source = cfg.effective_resolvers()
                self.assertEqual(resolvers, [])
                self.assertEqual(source, "padrão do dnsx (resolvers públicos)")


if __name__ == "__main__":
    unittest.main()
