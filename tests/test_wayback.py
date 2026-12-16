"""wayback: superfície HISTÓRICA (Web Archive / Common Crawl).

O que estes testes travam:

1. **Nome novo vira `host:`** e é **resolvido na mesma rodada** — o passo é tier 0 e roda
   antes do `dnsx`; sem isso o nome entraria no diff como "novo ativo sem evidência de DNS".
2. **Caminho é histórico, não medição** — recebe `historico=sim` (não pode inflar a leitura
   de "aplicações" como se existisse hoje).
3. **Privacidade** — de query string grava-se só o NOME do parâmetro; o VALOR (token) nunca.
4. **Fora de escopo é contado**, não sumido.
5. **Teto conta o excedente** (`wayback_truncated`), nunca o esconde (D49).
"""

from __future__ import annotations

import unittest

from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1


class WaybackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(
        self,
        urls: list[str],
        dns_extra: dict | None = None,
        only: list[str] | None = None,
        **cfg_extra,
    ):
        cfg_extra.setdefault("endpoint_discovery_mode", "off")
        self.cfg = self.sb.write_config(**cfg_extra)
        scope = self.sb.scope("exemplo", tier_max=1, cidrs=[])
        subs, dns = run_fixtures_v1()
        if dns_extra:
            dns.update(dns_extra)
        self.sb.write_fixtures(subs, dns)
        self.sb.write_gau_fixtures(urls)
        return run_scan(
            self.cfg,
            scope,
            self.store,
            only=only or ["wayback"],
            skip=["subfinder"],
        )

    def _dominio(self, run_id: int, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
                "AND entity_key = 'domain:example.com'",
                (run_id, attribute),
            )
        }

    def _hosts_gau(self, run_id: int) -> set[str]:
        return {
            row["label"]
            for row in self.conn.execute(
                "SELECT DISTINCT e.label AS label FROM run_observations o "
                "JOIN entities e ON e.entity_key = o.entity_key "
                "WHERE o.run_id = ? AND o.attribute = 'source' AND o.value = 'gau:wayback'",
                (run_id,),
            )
        }

    def _endpoint(self, run_id: int, label_frag: str, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT o.value AS value FROM run_observations o "
                "WHERE o.run_id = ? AND o.attribute = ? AND o.entity_key LIKE 'endpoint:%' "
                "AND o.entity_key LIKE ?",
                (run_id, attribute, f"%{label_frag}%"),
            )
        }

    def _todos_os_valores(self, run_id: int) -> str:
        return "\n".join(
            str(row["value"])
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ?", (run_id,)
            )
        )

    def test_nome_novo_do_arquivo_vira_host_e_e_resolvido(self) -> None:
        summary = self._scan(
            ["https://antigo.example.com/", "http://www.example.com/antigo"],
            dns_extra={"antigo.example.com": {"a": ["52.10.20.44"]}},
            only=["wayback", "dnsx"],
        )
        self.assertIn("antigo.example.com", self._hosts_gau(summary.run_id))
        # resolvido na MESMA rodada: o passo é passivo e roda antes do dnsx
        attrs = self.store.current_attributes("host:antigo.example.com")
        self.assertIn("52.10.20.44", attrs.get("a", []))

    def test_caminho_entra_marcado_como_historico(self) -> None:
        summary = self._scan(["http://www.example.com/painel-antigo"])
        self.assertEqual(
            self._endpoint(summary.run_id, "painel-antigo", "historico"), {"sim"}
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "painel-antigo", "source"), {"gau:wayback"}
        )
        # NÃO é medição: nenhum status HTTP foi afirmado
        self.assertEqual(self._endpoint(summary.run_id, "painel-antigo", "http_status"), set())

    def test_valor_de_query_nunca_e_gravado(self) -> None:
        summary = self._scan(["http://www.example.com/painel?id=SEGREDO123"])
        valores = self._todos_os_valores(summary.run_id)
        self.assertNotIn("SEGREDO123", valores)
        # mas o NOME do parâmetro é registrado (é o que interessa)
        self.assertEqual(self._endpoint(summary.run_id, "painel", "query_keys"), {"id"})

    def test_url_que_contem_mas_nao_esta_sob_o_dominio_e_contada(self) -> None:
        """`example.com.evil.com` CONTÉM `example.com` — e NÃO está sob ele.

        É a armadilha clássica de fonte passiva: casar por substring deixaria um domínio
        de terceiro entrar como ativo do escopo (a mesma lição do §6.27 e do D7).
        """
        summary = self._scan(
            ["https://example.com.evil.com/x", "https://www.example.com/ok"]
        )
        self.assertEqual(self._dominio(summary.run_id, "wayback_out_of_scope"), {"1"})
        self.assertNotIn("example.com.evil.com", self._hosts_gau(summary.run_id))

    def test_sem_caminhos_quando_desligado(self) -> None:
        summary = self._scan(
            ["http://www.example.com/painel-antigo"], wayback_include_paths=False
        )
        self.assertIn("www.example.com", self._hosts_gau(summary.run_id))
        self.assertEqual(self._endpoint(summary.run_id, "painel-antigo", "historico"), set())

    def test_teto_conta_o_excedente(self) -> None:
        urls = [f"https://h{i}.example.com/" for i in range(5)]
        summary = self._scan(urls, wayback_max_urls=2)
        self.assertEqual(self._dominio(summary.run_id, "wayback_truncated"), {"3"})
        self.assertEqual(self._dominio(summary.run_id, "wayback_urls"), {"2"})

    def test_duplicata_do_arquivo_nao_infla_o_truncamento(self) -> None:
        """O arquivo repete a MESMA URL (vários snapshots): o teto conta URLs únicas."""
        urls = [
            "https://a.example.com/x",
            "https://a.example.com/x",
            "https://a.example.com/x",
            "https://b.example.com/y",
        ]
        summary = self._scan(urls, wayback_max_urls=1)
        self.assertEqual(self._dominio(summary.run_id, "wayback_urls"), {"1"})
        # só `b` ficou de fora — as duas repetições de `a` não são "URL não medida"
        self.assertEqual(self._dominio(summary.run_id, "wayback_truncated"), {"1"})

    def test_limite_de_hosts_conta_excedente_unico_e_preserva_caminhos(self) -> None:
        summary = self._scan([
            "https://a.example.com/x", "https://a.example.com/y",
            "https://b.example.com/x", "https://b.example.com/y",
            "https://a.example.com/z", "https://c.example.com/",
        ], wayback_max_hosts=1)
        self.assertIn("a.example.com", self._hosts_gau(summary.run_id))
        self.assertNotIn("b.example.com", self._hosts_gau(summary.run_id))
        self.assertEqual(self._dominio(summary.run_id, "wayback_hosts"), {"1"})
        self.assertEqual(self._dominio(summary.run_id, "wayback_hosts_truncated"), {"2"})
        self.assertEqual(self._dominio(summary.run_id, "wayback_urls"), {"3"})
