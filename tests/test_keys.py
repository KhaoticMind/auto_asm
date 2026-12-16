"""Testes de canonicalização de identidade (base do diff sem ruído)."""

from __future__ import annotations

import unittest

from asm.keys import (
    canon_domain,
    canon_host,
    canon_ip,
    domain_key,
    host_key,
    ip_key,
    is_under,
    root_domain_for,
    service_key,
    split_key,
)


class CanonTest(unittest.TestCase):
    def test_host_variants_collapse_to_one_identity(self) -> None:
        variants = [
            "WWW.Example.COM",
            "www.example.com.",
            "www.example.com:443",
            "  www.example.com  ",
            "*.www.example.com",
        ]
        keys = {host_key(v) for v in variants}
        self.assertEqual(keys, {"host:www.example.com"})

    def test_idn_becomes_punycode(self) -> None:
        # IDNA (RFC 3490) — grafias diferentes do mesmo domínio colapsam
        self.assertEqual(canon_domain("PETROBRÁS.com"), "xn--petrobrs-fza.com")
        self.assertEqual(canon_domain("petrobrás.com."), "xn--petrobrs-fza.com")

    def test_ip_mapped_and_zones(self) -> None:
        self.assertEqual(canon_ip("::ffff:192.0.2.1"), "192.0.2.1")
        self.assertEqual(canon_ip("2001:0DB8::0001"), "2001:db8::1")
        self.assertEqual(canon_ip("fe80::1%eth0"), "fe80::1")

    def test_canon_host_of_ip_literal(self) -> None:
        self.assertEqual(canon_host("192.0.2.10:80"), "192.0.2.10")
        self.assertEqual(host_key("192.0.2.10"), "host:192.0.2.10")

    def test_service_and_split(self) -> None:
        self.assertEqual(service_key("192.0.2.1", 443), "service:192.0.2.1:443/tcp")
        self.assertEqual(split_key(domain_key("example.com")), ("domain", "example.com"))

    def test_is_under_requires_label_boundary(self) -> None:
        self.assertTrue(is_under("a.example.com", "example.com"))
        self.assertTrue(is_under("example.com", "example.com"))
        self.assertFalse(is_under("notexample.com", "example.com"))
        self.assertFalse(is_under("example.com.evil.net", "example.com"))

    def test_root_domain_prefers_scope_domain(self) -> None:
        known = ["example.com", "sub.example.com"]
        self.assertEqual(root_domain_for("api.sub.example.com", known), "sub.example.com")
        self.assertEqual(root_domain_for("api.example.com", known), "example.com")
        # fallback documentado quando não pertence ao escopo
        self.assertEqual(root_domain_for("a.b.c.outro.net", known), "outro.net")


if __name__ == "__main__":
    unittest.main()
