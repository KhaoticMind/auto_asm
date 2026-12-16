"""Testes da classificação de provedor/ASN (offline, determinística)."""

from __future__ import annotations

import gzip
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

from asm.providers import (
    cached_ranges,
    classify_host,
    classify_ip,
    load_range_files,
    lookup_asns,
    provider_from_asn_org,
    provider_from_cdn_name,
    provider_from_cname,
    provider_from_ip,
)

AWS_RANGES = [(ipaddress.ip_network("52.0.0.0/8"), "aws", "AMAZON")]


class IpClassificationTest(unittest.TestCase):
    def test_internal_ranges(self) -> None:
        for ip, kind in [
            ("10.28.4.11", "rfc1918"),
            ("172.16.80.5", "rfc1918"),
            ("192.168.1.1", "rfc1918"),
            ("100.64.0.1", "cgnat"),
            ("fc00::1", "ula"),
        ]:
            self.assertEqual(classify_ip(ip), ("internal", kind), ip)
        # loopback/link-local/documentação são 'reservado', NÃO 'interno'
        for ip, kind in [
            ("fe80::1", "link-local"),
            ("127.0.0.1", "loopback"),
            ("203.0.113.10", "documentacao"),
        ]:
            self.assertEqual(classify_ip(ip), ("reservado", kind), ip)

    def test_public_ips_are_not_internal(self) -> None:
        for ip in ["8.8.8.8", "9.9.9.9", "34.102.155.121", "2606:4700::1"]:
            self.assertIsNone(classify_ip(ip), ip)

    def test_documentation_ranges_are_reserved_not_internal(self) -> None:
        self.assertEqual(classify_ip("203.0.113.10"), ("reservado", "documentacao"))

    def test_invalid_ip(self) -> None:
        self.assertIsNone(classify_ip("não-é-ip"))


class SignatureTest(unittest.TestCase):
    def test_cname_suffixes(self) -> None:
        cases = {
            "alb-external-123.sa-east-1.elb.amazonaws.com": "aws",
            "d1mvtfdi4vn0in.cloudfront.net": "aws",
            "x.azurewebsites.net": "azure",
            "y.brazilsouth.cloudapp.azure.com": "azure",
            "z.hana.ondemand.com": "sap",
            "st1.edge.sfdc-xwy4ub.edge2.salesforce.com": "salesforce",
            "fruprvp-us.vmwarehorizon.com": "vmware",
            "webdir.online.lync.com": "microsoft",
            "cdn.azionedge.net": "azion",
            "e.akamaiedge.net": "akamai",
        }
        for cname, expected in cases.items():
            self.assertEqual(provider_from_cname(cname), expected, cname)

    def test_unknown_cname(self) -> None:
        self.assertIsNone(provider_from_cname("interno.exemplo.com.br"))

    def test_cdn_names(self) -> None:
        self.assertEqual(provider_from_cdn_name("google"), "gcp")
        self.assertEqual(provider_from_cdn_name("cloudflare"), "cloudflare")
        self.assertEqual(provider_from_cdn_name("Amazon"), "aws")
        # nome desconhecido: usa o próprio rótulo, não inventa provedor
        self.assertEqual(provider_from_cdn_name("provedor-novo"), "provedornovo")
        self.assertIsNone(provider_from_cdn_name(None))

    def test_platform_names_are_recognized(self) -> None:
        """SAN de plataforma do provedor não é dependência do cliente."""
        from asm.providers import is_platform_name

        for name in (
            "brazilsouth-01.azurewebsites.net",
            "azurewebsites.net",
            "02.brazilsouth.c.azurewebsites.net",
            "x.elb.amazonaws.com",
            "d33rfzh3b1oeyz.cloudfront.net",
            "waws-prod-cq1-027.sip.azurewebsites.windows.net",
        ):
            self.assertIsNotNone(is_platform_name(name), name)
        for name in ("portal-externo.com.br", "empresa-aliada.com", "outro.com", "dominio-terceiro.com.br"):
            self.assertIsNone(is_platform_name(name), name)

    def test_asn_org_keywords(self) -> None:
        self.assertEqual(provider_from_asn_org("CLARO S.A."), "claro")
        self.assertEqual(provider_from_asn_org("AMAZON-02"), "aws")
        self.assertEqual(provider_from_asn_org("MICROSOFT-CORP-NA"), "azure")
        self.assertEqual(provider_from_asn_org("GOOGLE-LLC"), "gcp")
        self.assertIsNone(provider_from_asn_org("OPERADORA LOCAL"))


class ClassifyHostTest(unittest.TestCase):
    def test_internal_beats_everything(self) -> None:
        verdict = classify_host(
            ips=["10.1.2.3"],
            cnames=["x.elb.amazonaws.com"],
            cdn_names=["cloudflare"],
        )
        self.assertEqual(verdict.provider, "internal")
        self.assertEqual(verdict.method, "internal")
        self.assertEqual(verdict.detail, "rfc1918")

    def test_cname_beats_cdn_and_range(self) -> None:
        verdict = classify_host(
            ips=["52.1.2.3"], cnames=["x.elb.amazonaws.com"], ranges=AWS_RANGES
        )
        self.assertEqual((verdict.provider, verdict.method), ("aws", "cname"))

    def test_cdn_when_no_cname(self) -> None:
        verdict = classify_host(ips=["34.102.155.121"], cdn_names=["google"])
        self.assertEqual((verdict.provider, verdict.method), ("gcp", "cdn"))

    def test_asn_org_when_no_cname(self) -> None:
        verdict = classify_host(
            ips=["34.102.155.121"],
            asn_info={"34.102.155.121": (15169, "US", "GOOGLE")},
        )
        self.assertEqual((verdict.provider, verdict.method), ("gcp", "asn_org"))
        self.assertEqual(verdict.asn, 15169)
        self.assertEqual(verdict.asn_country, "US")

    def test_ip_range_fallback(self) -> None:
        verdict = classify_host(ips=["52.9.9.9"], ranges=AWS_RANGES)
        self.assertEqual((verdict.provider, verdict.method), ("aws", "ip_range"))

    def test_unknown_when_nothing_matches(self) -> None:
        verdict = classify_host(ips=["198.100.1.1"])
        self.assertEqual((verdict.provider, verdict.method), ("unknown", "unknown"))
        self.assertEqual(verdict.all_providers, [])

    def test_multiple_providers_are_recorded(self) -> None:
        verdict = classify_host(
            ips=["52.1.2.3"], cnames=["x.elb.amazonaws.com"], cdn_names=["cloudflare"]
        )
        self.assertEqual(verdict.provider, "aws")
        self.assertEqual(verdict.all_providers, ["aws", "cloudflare"])


class AsnDbTest(unittest.TestCase):
    def _write_db(self, path: Path) -> None:
        lines = [
            "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET",
            "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE",
            "198.51.100.0\t198.51.100.255\t64512\tBR\tEXEMPLO INDUSTRIA S.A.",
            "200.160.0.0\t200.160.7.255\t22548\tBR\tNIC.BR",
        ]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_lookup_with_merge_join(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "asn.tsv"
            self._write_db(path)
            out = lookup_asns(
                ["198.51.100.7", "8.8.8.8", "1.0.0.1", "192.0.2.10", "1.2.3.4"], path
            )
            self.assertEqual(out["198.51.100.7"], (64512, "BR", "EXEMPLO INDUSTRIA S.A."))
            self.assertEqual(out["8.8.8.8"][0], 15169)
            self.assertEqual(out["1.0.0.1"][0], 13335)
            self.assertNotIn("192.0.2.10", out)  # buraco: sem ASN
            self.assertNotIn("1.2.3.4", out)

    def test_lookup_reads_gzip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "asn.tsv.gz"
            with gzip.open(path, "wt", encoding="utf-8") as fh:
                fh.write("8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n")
            out = lookup_asns(["8.8.8.8"], path)
            self.assertEqual(out["8.8.8.8"][2], "GOOGLE")

    def test_missing_db_is_not_fatal(self) -> None:
        self.assertEqual(lookup_asns(["8.8.8.8"], Path("/nao/existe.tsv")), {})

    def test_ipv6_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "asn.tsv"
            self._write_db(path)
            self.assertEqual(lookup_asns(["2606:4700::1"], path), {})


class RangeFileTest(unittest.TestCase):
    def test_loads_aws_gcp_cloudflare_azure_and_simple_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "aws-ip-ranges.json").write_text(
                json.dumps({"prefixes": [{"ip_prefix": "52.0.0.0/8", "service": "AMAZON"}]}),
                encoding="utf-8",
            )
            (folder / "gcp-cloud.json").write_text(
                json.dumps({"prefixes": [{"ipv4Prefix": "34.0.0.0/8", "service": "Google Cloud"}]}),
                encoding="utf-8",
            )
            (folder / "cloudflare-ips.json").write_text(
                json.dumps({"result": {"ipv4_cidrs": ["104.16.0.0/13"], "ipv6_cidrs": ["2606:4700::/32"]}}),
                encoding="utf-8",
            )
            (folder / "azure-servicetags.json").write_text(
                json.dumps({"values": [{"name": "AzureCloud.brazilsouth",
                                        "properties": {"addressPrefixes": ["4.228.0.0/16"]}}]}),
                encoding="utf-8",
            )
            (folder / "proprio.txt").write_text("198.51.0.0/16\tcliente\n", encoding="utf-8")
            ranges = load_range_files(folder)

        found = {(str(net), prov) for net, prov, _d in ranges}
        self.assertIn(("52.0.0.0/8", "aws"), found)
        self.assertIn(("34.0.0.0/8", "gcp"), found)
        self.assertIn(("104.16.0.0/13", "cloudflare"), found)
        self.assertIn(("2606:4700::/32", "cloudflare"), found)
        self.assertIn(("4.228.0.0/16", "azure"), found)
        self.assertIn(("198.51.0.0/16", "cliente"), found)
        self.assertIsNotNone(provider_from_ip("4.228.2.219", ranges))

    def test_invalid_entries_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "quebrado.json").write_text("{ isso não é json", encoding="utf-8")
            (folder / "misto.txt").write_text(
                "não-é-cidr\txxx\n10.0.0.0/8\tinterno\n", encoding="utf-8"
            )
            ranges = load_range_files(folder)
        self.assertEqual([(str(n), p) for n, p, _d in ranges], [("10.0.0.0/8", "interno")])

    def test_missing_dir_returns_empty(self) -> None:
        self.assertEqual(load_range_files("/nao/existe"), [])
        self.assertEqual(cached_ranges(None), [])


if __name__ == "__main__":
    unittest.main()
