"""Testes das regras de atribuição de serviço/SO (derivação, sem rede)."""

from __future__ import annotations

import unittest

from asm.fingerprints import DERIVATION, RULES_VERSION, classify, collect_signals


class SignalTest(unittest.TestCase):
    def test_maps_observation_attributes_to_signals(self) -> None:
        signals = collect_signals(
            [
                ("http_server", "Microsoft-IIS/10.0"),
                ("tech", "IIS"),
                ("tech", "ASP.NET"),
                ("http_status", "200"),
                ("open_port", "443/tcp"),
                ("cname", "x.elb.amazonaws.com"),
            ]
        )
        self.assertEqual(signals["server"], ["Microsoft-IIS/10.0"])
        self.assertEqual(signals["tech"], ["IIS", "ASP.NET"])
        self.assertEqual(signals["cname"], ["x.elb.amazonaws.com"])
        self.assertEqual(signals["port"], ["443/tcp"])
        self.assertNotIn("http_status", signals)  # não mapeado: sem regra usando

    def test_deduplicates_repeated_values(self) -> None:
        signals = collect_signals([("tech", "IIS"), ("tech", "IIS")])
        self.assertEqual(signals["tech"], ["IIS"])


class ClassifyTest(unittest.TestCase):
    def test_os_and_app_server_from_iis(self) -> None:
        verdicts = classify(collect_signals([("http_server", "Microsoft-IIS/10.0")]))
        self.assertEqual(verdicts["app_server"].value, "IIS")
        self.assertEqual(verdicts["app_server"].confidence, "high")
        self.assertEqual(verdicts["os"].value, "Windows Server")
        self.assertEqual(verdicts["os"].confidence, "medium")
        self.assertTrue(verdicts["os"].evidence)

    def test_appliance_beats_generic_linux(self) -> None:
        verdicts = classify(collect_signals([("http_server", "BigIP")]))
        self.assertEqual(verdicts["os"].value, "Appliance de rede")
        self.assertEqual(verdicts["edge"].value, "F5 BIG-IP")

    def test_nginx_is_high_for_server_and_low_for_os(self) -> None:
        verdicts = classify(collect_signals([("http_server", "nginx/1.24.0")]))
        self.assertEqual(verdicts["app_server"].confidence, "high")
        self.assertEqual(verdicts["os"].confidence, "low")  # inferência, não fato

    def test_label_drives_service_kind(self) -> None:
        cases = {
            "vpn.exemplo.com.br": "acesso remoto / VPN",
            "hml-portal.exemplo.com.br": "homologação / teste",
            "webmail.exemplo.com.br": "webmail / e-mail",
            "ns.gte.exemplo.com.br": "DNS",
            "grafana.exemplo.com.br": "observabilidade",
        }
        for label, expected in cases.items():
            verdicts = classify({}, label=label)
            self.assertIn("service_kind", verdicts, label)
            self.assertEqual(verdicts["service_kind"].value, expected, label)

    def test_homologation_is_flagged_even_without_http(self) -> None:
        verdicts = classify({"label": ["homologa-app.exemplo.com.br"]})
        self.assertEqual(verdicts["service_kind"].value, "homologação / teste")
        self.assertEqual(verdicts["service_kind"].confidence, "medium")

    def test_label_matching_is_by_token_not_substring(self) -> None:
        """Regressão: substring inflava 'CI/CD' para 41 hosts na 1ª rodada.

        `git` casaria com di**git**al, `ci` com assis**tê**ncia, `api` com c**api**tulo.
        """
        falsos = [
            "digital.exemplo.com.br",
            "assistencia.exemplo.com.br",
            "capitulo.exemplo.com.br",
            "device-services.exemplo.com.br",
            "deviceservices.exemplo.com.br",
            "noticias.exemplo.com.br",
        ]
        for label in falsos:
            verdicts = classify({}, label=label)
            self.assertNotEqual(
                verdicts.get("service_kind").value if "service_kind" in verdicts else None,
                "CI/CD / código",
                label,
            )
        # e os verdadeiros continuam casando
        for label, expected in {
            "git.exemplo.com.br": "CI/CD / código",
            "gitlab.exemplo.com.br": "CI/CD / código",
            "ns.gte.exemplo.com.br": "DNS",
            "hml-app.exemplo.com.br": "homologação / teste",
        }.items():
            self.assertEqual(classify({}, label=label)["service_kind"].value, expected, label)

    def test_no_signals_means_no_verdict(self) -> None:
        self.assertEqual(classify({"label": ["algum.exemplo.com.br"]}), {})

    def test_higher_confidence_wins(self) -> None:
        # `server: gws` (Google Web Server) não tem regra; combinação genérica não deve
        # sobrescrever uma conclusão 'high' já obtida
        verdicts = classify(
            collect_signals([("http_server", "cloudflare"), ("cdn", "cloudflare")])
        )
        self.assertEqual(verdicts["edge"].value, "Cloudflare")
        self.assertEqual(verdicts["edge"].confidence, "high")

    def test_rules_are_versioned(self) -> None:
        self.assertTrue(RULES_VERSION)
        self.assertEqual(DERIVATION, f"fingerprint@{RULES_VERSION}")


if __name__ == "__main__":
    unittest.main()
