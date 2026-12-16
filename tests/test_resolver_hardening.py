"""Testes para endurecimento do resolver (item 1: não vazar para públicos)."""

from __future__ import annotations

import tempfile
import unittest
import unittest.mock
from pathlib import Path

from asm.collectors.dnsx import DnsxCollector
from asm.collectors.ptr_axfr import PtrAxfrCollector
from asm.collectors.ptr_lookup import PtrLookupCollector
from asm.collectors.wildcard import WildcardCollector
from asm.config import Config
from asm.health import check_dns, HealthResult
from asm.keys import host_key
from asm.scope import Scope


class MockCtx:
    """Objeto mínimo para satisfazer as assinaturas de targets()."""

    def __init__(self, cfg: Config, scope: Scope) -> None:
        import logging
        self.cfg = cfg
        self.scope = scope
        self.logger = logging.getLogger("asm")


class ResolverHardeningTest(unittest.TestCase):
    def _cfg(self, allow_public: bool = False, resolvers: str = "") -> Config:
        with tempfile.TemporaryDirectory() as tmp:
            overrides = {
                "dnsx_resolvers": resolvers,
                "allow_public_dns_resolvers": allow_public,
            }
            return Config.load(home=tmp, overrides=overrides)

    def _scope(self) -> Scope:
        from asm.scope import Scope

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.json"
            path.write_text(
                "{"
                '"name":"teste",'
                '"authorization_ref":"ROE-001",'
                '"tier_max":1,'
                '"domains":["example.com"],'
                '"cidrs":[],'
                '"exclude_hosts":[]'
                "}",
                encoding="utf-8",
            )
            return Scope.from_file(path)

    def test_check_dns_fails_when_no_resolver_and_no_flag(self) -> None:
        cfg = self._cfg(allow_public=False, resolvers="")
        scope = self._scope()

        with unittest.mock.patch("asm.config.system_resolvers_with_port", return_value=[]):
            from asm.collectors.base import CollectorContext
            from asm.runner import Runner

            conn_mock = unittest.mock.MagicMock()
            runner = Runner(
                conn=conn_mock,
                cfg=cfg,
                scope=scope,
                run_id=1,
                run_dir=Path("/tmp"),
                dry_run=True,
            )
            ctx = CollectorContext(
                cfg=cfg,
                scope=scope,
                store=conn_mock,
                runner=runner,
                conn=conn_mock,
                run_id=1,
                logger=cfg._logger if hasattr(cfg, "_logger") else unittest.mock.MagicMock(),
                dry_run=True,
            )
            result = check_dns(ctx, timeout_s=1)
        self.assertFalse(result.ok)
        self.assertIn("--allow-public-resolvers", result.reason)
        self.assertIn("8.8.8.8", result.reason)

    def test_check_dns_allows_when_flag_set(self) -> None:
        cfg = self._cfg(allow_public=True, resolvers="")
        scope = self._scope()

        with unittest.mock.patch("asm.config.system_resolvers_with_port", return_value=[]):
            from asm.collectors.base import CollectorContext
            from asm.runner import Runner

            conn_mock = unittest.mock.MagicMock()
            runner = Runner(
                conn=conn_mock, cfg=cfg, scope=scope, run_id=1, run_dir=Path("/tmp"), dry_run=True
            )
            runner.tool_path = unittest.mock.Mock(return_value="/nonexistent/dnsx")
            ctx = CollectorContext(
                cfg=cfg,
                scope=scope,
                store=conn_mock,
                runner=runner,
                conn=conn_mock,
                run_id=1,
                logger=unittest.mock.MagicMock(),
                dry_run=True,
            )
            result = check_dns(ctx, timeout_s=1)
        self.assertNotIn("--allow-public-resolvers", result.reason)

    def test_dnsx_skips_when_no_resolver(self) -> None:
        cfg = self._cfg(allow_public=False, resolvers="")
        scope = self._scope()
        ctx = MockCtx(cfg, scope)

        with unittest.mock.patch("asm.config.system_resolvers_with_port", return_value=[]):
            coll = DnsxCollector()
            self.assertEqual(coll.targets(ctx), [])

    def test_wildcard_skips_when_no_resolver(self) -> None:
        cfg = self._cfg(allow_public=False, resolvers="")
        scope = self._scope()
        ctx = MockCtx(cfg, scope)

        with unittest.mock.patch("asm.config.system_resolvers_with_port", return_value=[]):
            coll = WildcardCollector()
            self.assertEqual(coll.targets(ctx), [])

    def test_ptr_lookup_skips_when_no_resolver(self) -> None:
        cfg = self._cfg(allow_public=False, resolvers="")
        scope = self._scope()
        ctx = MockCtx(cfg, scope)

        with unittest.mock.patch("asm.config.system_resolvers_with_port", return_value=[]):
            coll = PtrLookupCollector()
            self.assertEqual(coll.targets(ctx), [])

    def test_ptr_axfr_skips_when_no_resolver(self) -> None:
        cfg = self._cfg(allow_public=False, resolvers="")
        scope = self._scope()
        ctx = MockCtx(cfg, scope)

        with unittest.mock.patch("asm.config.system_resolvers_with_port", return_value=[]):
            coll = PtrAxfrCollector()
            self.assertEqual(coll.targets(ctx), [])


if __name__ == "__main__":
    unittest.main()
