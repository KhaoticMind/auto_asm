"""Testes da lógica de wildcard DNS (a fonte nº 1 de falso-positivo em ASM)."""

from __future__ import annotations

import unittest

from asm.normalize import has_independent_evidence, is_wildcard_match

ZONE = {
    "ips": {"198.51.100.7"},
    "cnames": set(),
    "resolved": 5,
    "probed": 5,
    "labels": [],
}


class WildcardTest(unittest.TestCase):
    def test_subset_of_wildcard_ips_is_match(self) -> None:
        self.assertTrue(is_wildcard_match({"a": {"198.51.100.7"}}, ZONE))

    def test_extra_ip_means_real_host(self) -> None:
        signals = {"a": {"198.51.100.7", "203.0.113.10"}}
        self.assertFalse(is_wildcard_match(signals, ZONE))

    def test_no_dns_is_not_a_match(self) -> None:
        self.assertFalse(is_wildcard_match({}, ZONE))

    def test_cname_match(self) -> None:
        zone = {"ips": set(), "cnames": {"edge.cdn.net"}, "resolved": 5, "probed": 5}
        self.assertTrue(is_wildcard_match({"cname": {"edge.cdn.net"}}, zone))
        self.assertFalse(is_wildcard_match({"cname": {"outro.cdn.net"}}, zone))

    def test_independent_evidence(self) -> None:
        self.assertTrue(has_independent_evidence({"source": {"subfinder:crtsh"}}))
        self.assertTrue(has_independent_evidence({"mx": {"10 mail.example.com"}}))
        self.assertFalse(has_independent_evidence({"a": {"198.51.100.7"}}))


if __name__ == "__main__":
    unittest.main()
