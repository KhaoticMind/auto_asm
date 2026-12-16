"""Testes dos parsers (JSONL real do subfinder/dnsx, sem rede)."""

from __future__ import annotations

import json
import logging
import unittest

from asm.collectors.base import CollectorContext
from asm.collectors.dnsx import DnsxCollector
from asm.collectors.subfinder import SubfinderCollector
from asm.collectors.wildcard import WildcardCollector
from asm.runner import ToolRunResult
from tests.helpers import Sandbox

SUBFINDER_OUT = "\n".join(
    json.dumps(obj)
    for obj in [
        {"host": "www.example.com", "input": "example.com", "source": "crtsh"},
        {"host": "API.example.com.", "input": "example.com", "source": "dnsdumpster"},
        {"host": "", "input": "example.com", "source": "crtsh"},
    ]
)

DNSX_OUT = "\n".join(
    json.dumps(obj)
    for obj in [
        {
            "host": "example.com",
            "status_code": "NOERROR",
            "a": ["203.0.113.10"],
            "aaaa": ["2001:db8::1"],
            "cname": ["example.com.cdn.net."],
            "ns": ["ns1.example.com.", "ns2.example.com."],
            "mx": ["10 mail.example.com."],
            "txt": ["v=spf1 include:_spf.example.com -all"],
            "soa": ["ns1.example.com."],
            "caa": ["0 issue letsencrypt.org"],
            "ttl": 300,
        },
        {"host": "www.example.com", "status_code": "NOERROR", "a": ["10.1.2.3"],
         "has_internal_ips": True, "internal_ips": ["10.1.2.3"]},
    ]
) + "\n{linha invalida}\n"


def make_result(tool: str, stdout: str, tier: int = 1) -> ToolRunResult:
    return ToolRunResult(
        tool_run_id=None,
        step=tool,
        tool=tool,
        tool_version="test",
        tier=tier,
        argv=[tool],
        status="ok",
        stdout=stdout,
    )


class ParserTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.conn, self.store = self.sb.open_db()
        self.scope = self.sb.scope()
        self.run_id = self.store.start_run(self.scope, 1)
        self.ctx = CollectorContext(
            cfg=self.cfg,
            scope=self.scope,
            store=self.store,
            runner=None,  # type: ignore[arg-type]
            conn=self.conn,
            run_id=self.run_id,
            logger=logging.getLogger("test"),
        )

    def tearDown(self) -> None:
        self.sb.cleanup()

    def test_subfinder_parse(self) -> None:
        observations = list(
            SubfinderCollector().parse(
                self.ctx, make_result("subfinder", SUBFINDER_OUT, tier=0), ["example.com"]
            )
        )
        self.assertIn(
            ("host:www.example.com", "host", "www.example.com", "source", "subfinder:crtsh"),
            observations,
        )
        # host com caixa alta/ponto final é canonicalizado
        self.assertIn(
            ("host:api.example.com", "host", "api.example.com", "parent_domain", "example.com"),
            observations,
        )
        # nenhuma entidade foi criada com key vazia
        self.assertNotIn(None, [o[0] for o in observations])
        self.assertNotIn("host:", [o[0] for o in observations])
        # a relação domínio->subdomínio NÃO é duplicada no domínio (evita ruído no diff)
        self.assertFalse([o for o in observations if o[2] == "has_subdomain"])

    def test_dnsx_parse_normalizes_records_and_creates_ips(self) -> None:
        observations = list(
            DnsxCollector().parse(
                self.ctx,
                make_result("dnsx", DNSX_OUT),
                ["example.com", "www.example.com", "sem-resposta.example.com"],
            )
        )
        flat = set(observations)
        self.assertIn(("host:example.com", "host", "example.com", "cname", "example.com.cdn.net"), flat)
        self.assertIn(("host:example.com", "host", "example.com", "ns", "ns1.example.com"), flat)
        self.assertIn(("host:example.com", "host", "example.com", "mx", "10 mail.example.com"), flat)
        self.assertIn(("host:example.com", "host", "example.com", "aaaa", "2001:db8::1"), flat)
        self.assertIn(("host:example.com", "host", "example.com", "dns_status", "NOERROR"), flat)
        # elo nome -> IP: entidade de IP criada com a família
        self.assertIn(("ip:203.0.113.10", "ip", "203.0.113.10", "family", "ipv4"), flat)
        self.assertIn(("ip:2001:db8::1", "ip", "2001:db8::1", "family", "ipv6"), flat)
        # o dnsx sinaliza faixa privada: vira achado de primeira classe
        self.assertIn(
            ("host:www.example.com", "host", "www.example.com", "flag", "internal_ip"), flat
        )
        self.assertIn(
            ("host:www.example.com", "host", "www.example.com", "internal_ip", "10.1.2.3"), flat
        )
        # host que não respondeu não é silêncio: fica registrado — e a classificação vive
        # em `extra_observations` (agregado do fim, não do lote)
        coletor = DnsxCollector()
        list(coletor.parse(self.ctx, make_result("dnsx", DNSX_OUT), ["sem-resposta.example.com"]))
        self.assertIn(
            ("host:sem-resposta.example.com", "host", "sem-resposta.example.com", "dns_status", "no_answer"),
            set(coletor.extra_observations(self.ctx)),
        )
        # linha inválida foi contada, não derrubou o parse
        result = make_result("dnsx", DNSX_OUT)
        list(DnsxCollector().parse(self.ctx, result, ["example.com"]))
        self.assertEqual(result.parse_errors, 1)

    def test_wildcard_zone_detection(self) -> None:
        labels = [f"asm-wild-{i}{i}{i}{i}.example.com" for i in range(5)]
        stdout = "\n".join(
            json.dumps({"host": label, "status_code": "NOERROR", "a": ["198.51.100.7"]})
            for label in labels
        )
        observations = list(
            WildcardCollector().parse(self.ctx, make_result("dnsx", stdout), labels)
        )
        zones = self.store.wildcard_zones(self.run_id)
        self.assertIn("example.com", zones)
        self.assertEqual(zones["example.com"]["ips"], {"198.51.100.7"})
        self.assertIn(
            ("domain:example.com", "domain", "example.com", "wildcard_detected", "1"),
            set(observations),
        )


if __name__ == "__main__":
    unittest.main()


class HttpxHeaderTest(unittest.TestCase):
    """`-irh`: é o que revela a aplicação atrás de WAF — e o que NÃO pode vazar credencial."""

    def test_records_cookie_names_but_never_values(self) -> None:
        from asm.collectors.httpx import _header_observations

        obj = {
            "header": {
                "set_cookie": [
                    "SESSION=abc123segredo; Path=/; HttpOnly",
                    "BIGipServerpool_dmz=1234567890.20480.0000; path=/",
                ]
            }
        }
        obs = list(_header_observations(obj, "host:a.example.com", "host", "a.example.com"))
        names = [o[4] for o in obs]
        self.assertIn("session", names)
        self.assertIn("bigipserverpool_dmz", names)
        blob = json.dumps(obs)
        self.assertNotIn("abc123segredo", blob)
        self.assertNotIn("1234567890", blob)

    def test_allows_identity_headers_and_blocks_credentials(self) -> None:
        from asm.collectors.httpx import _header_observations

        obj = {
            "header": {
                "x_powered_by": "ASP.NET",
                "x_jenkins": "2.4",
                "cf_ray": "a48e7fb3688368cd-JDO",
                "authorization": "Bearer eyJhbGciOi",
                "x_api_token": "abc",
                "x_custom_thing": "nope",
            }
        }
        values = [o[4] for o in list(_header_observations(obj, "k", "host", "a.example.com"))]
        self.assertIn("x_powered_by: ASP.NET", values)
        self.assertIn("x_jenkins: 2.4", values)
        self.assertTrue(any(v.startswith("cf_ray:") for v in values))
        for v in values:
            self.assertNotIn("authorization", v)
            self.assertNotIn("token", v)
            self.assertNotIn("custom_thing", v)

    def test_sanitizes_tokens_in_url_and_long_random_string(self) -> None:
        from asm.collectors.httpx import _sanitize_value

        self.assertEqual(
            _sanitize_value("location", "https://sso.example.com/login?token=abc123#x"),
            "https://sso.example.com/login?<redigido>",
        )
        self.assertIn("<redigido>", _sanitize_value("x_amz_request_id", "AKIAIOSFODNN7EXAMPLE1234567890"))

    def test_cookies_reveal_application_behind_waf(self) -> None:
        """O caso que motivou o recurso: Server reescrito pelo F5, app Java por cookie."""
        from asm.fingerprints import classify, collect_signals

        signals = collect_signals(
            [
                ("http_server", "BigIP"),
                ("http_cookie", "jsessionid"),
                ("http_cookie", "bigipserverpool_dmz"),
                ("http_header", "x_powered_by: asp.net"),
            ]
        )
        verdicts = classify(signals)
        self.assertEqual(verdicts["edge"].value, "F5 BIG-IP")
        self.assertEqual(verdicts["edge"].confidence, "high")
        self.assertIn(verdicts["app_platform"].value, (".NET / ASP.NET", "Java (servlet/JSP)"))
        self.assertEqual(verdicts["app_platform"].confidence, "high")
