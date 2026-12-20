"""Digest prático entre rodadas (`asm/digest.py`): classes acionáveis do diff.

O diff bruto (`asm.diff`) dá a diferença de conjuntos; o digest classifica o
mesmo dado na pergunta do analista ("o que aconteceu na prática?") — superfície
nova/perdida, rotação de endereços, postura HTTP, TLS, stack, superfície
medida — e conta o ruído À PARTE (nunca esconde). Testes offline: só leitura
do banco semeado, nenhuma rede, nenhuma ferramenta.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from asm.digest import digest_par
from tests.helpers import Sandbox


def _z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class DigestTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()
        self.de = self.store.start_run(self.scope, 1, config_hash="t", status="done")
        self.para = self.store.start_run(self.scope, 1, config_hash="t", status="done")
        self._seed()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _obs(self, run: int, key: str, etype: str, attr: str, value: str, label: str) -> None:
        self.store.observe(run, key, etype, attr, value, label=label)

    def _seed(self) -> None:
        agora = datetime.now(timezone.utc)
        longe, perto = _z(agora + timedelta(days=200)), _z(agora + timedelta(days=10))
        # rodada anterior
        self._obs(self.de, "host:a.exemplo.com", "host", "dns_status", "NOERROR", "a.exemplo.com")
        self._obs(self.de, "host:a.exemplo.com", "host", "a", "203.0.113.1", "a.exemplo.com")
        self._obs(self.de, "host:a.exemplo.com", "host", "source", "subfinder:crtname", "a.exemplo.com")
        self._obs(self.de, "host:a.exemplo.com", "host", "provider", "AWS", "a.exemplo.com")
        self._obs(self.de, "host:a.exemplo.com", "host", "http_status", "200", "a.exemplo.com")
        self._obs(self.de, "host:a.exemplo.com", "host", "tech", "nginx", "a.exemplo.com")
        self._obs(self.de, "host:a.exemplo.com", "host", "tls_issuer_dn", "CN=Old", "a.exemplo.com")
        self._obs(self.de, "host:a.exemplo.com", "host", "tls_not_after", longe, "a.exemplo.com")
        self._obs(self.de, "host:b.exemplo.com", "host", "dns_status", "NOERROR", "b.exemplo.com")
        self._obs(self.de, "host:b.exemplo.com", "host", "a", "203.0.113.2", "b.exemplo.com")
        self._obs(self.de, "host:b.exemplo.com", "host", "http_status", "200", "b.exemplo.com")
        self._obs(self.de, "host:b.exemplo.com", "host", "tls_not_after", perto, "b.exemplo.com")
        self._obs(self.de, "host:c.exemplo.com", "host", "dns_status", "no_answer", "c.exemplo.com")
        self._obs(self.de, "host:d.exemplo.com", "host", "dns_status", "NOERROR", "d.exemplo.com")
        self._obs(self.de, "endpoint:e1.exemplo.com/x", "endpoint", "historico", "sim", "e1.exemplo.com/x")
        self._obs(self.de, "endpoint:e2.exemplo.com/y", "endpoint", "http_status", "403", "e2.exemplo.com/y")
        self._obs(self.de, "endpoint:e3.exemplo.com/chunk-ABCD1234.js", "endpoint",
                  "http_status", "200", "e3.exemplo.com/chunk-ABCD1234.js")
        # rodada nova
        self._obs(self.para, "host:a.exemplo.com", "host", "dns_status", "NOERROR", "a.exemplo.com")
        self._obs(self.para, "host:a.exemplo.com", "host", "a", "198.51.100.9", "a.exemplo.com")
        self._obs(self.para, "host:a.exemplo.com", "host", "source", "subfinder:shodanct", "a.exemplo.com")
        self._obs(self.para, "host:a.exemplo.com", "host", "provider", "AWS", "a.exemplo.com")
        self._obs(self.para, "host:a.exemplo.com", "host", "http_status", "200", "a.exemplo.com")
        self._obs(self.para, "host:a.exemplo.com", "host", "tech", "apache", "a.exemplo.com")
        self._obs(self.para, "host:a.exemplo.com", "host", "tls_issuer_dn", "CN=New", "a.exemplo.com")
        self._obs(self.para, "host:a.exemplo.com", "host", "tls_not_after", longe, "a.exemplo.com")
        self._obs(self.para, "host:b.exemplo.com", "host", "dns_status", "NOERROR", "b.exemplo.com")
        self._obs(self.para, "host:b.exemplo.com", "host", "a", "203.0.113.2", "b.exemplo.com")
        self._obs(self.para, "host:b.exemplo.com", "host", "http_status", "403", "b.exemplo.com")
        self._obs(self.para, "host:b.exemplo.com", "host", "tls_not_after", perto, "b.exemplo.com")
        self._obs(self.para, "host:c.exemplo.com", "host", "dns_status", "NOERROR", "c.exemplo.com")
        self._obs(self.para, "host:e.exemplo.com", "host", "dns_status", "NOERROR", "e.exemplo.com")
        self._obs(self.para, "host:e.exemplo.com", "host", "a", "203.0.113.50", "e.exemplo.com")
        self._obs(self.para, "host:e.exemplo.com", "host", "source", "subfinder:shodanct", "e.exemplo.com")
        self._obs(self.para, "host:f.exemplo.com", "host", "dns_status", "no_answer", "f.exemplo.com")
        self._obs(self.para, "endpoint:e1.exemplo.com/x", "endpoint", "historico", "sim", "e1.exemplo.com/x")
        self._obs(self.para, "endpoint:e2.exemplo.com/y", "endpoint", "http_status", "200", "e2.exemplo.com/y")
        self._obs(self.para, "endpoint:e4.exemplo.com/api/v1", "endpoint", "endpoint_kind", "api", "e4.exemplo.com/api/v1")
        self._obs(self.para, "endpoint:e5.exemplo.com/velho", "endpoint", "historico", "sim", "e5.exemplo.com/velho")
        self.conn.commit()

    def test_classes_acionaveis(self) -> None:
        d = digest_par(self.conn, self.de, self.para)
        # superfície nova: c (virada medida) antes de e (descoberta nova)
        sn = d["superficie_nova"]
        self.assertEqual(sn["total"], 2)
        self.assertEqual([x["label"] for x in sn["itens"]], ["c.exemplo.com", "e.exemplo.com"])
        self.assertEqual(sn["itens"][1]["fonte"], "subfinder:shodanct")
        # superfície perdida: d era NOERROR e não foi redescoberto
        perd = d["superficie_perdida"]
        self.assertEqual(perd["virou"]["total"], 0)
        self.assertEqual(perd["nao_redescoberto"]["total"], 1)
        self.assertEqual(perd["nao_redescoberto"]["itens"][0]["label"], "d.exemplo.com")
        # rotação: a trocou IP, mesmo provedor (AWS)
        rot = d["rotacao"]
        self.assertEqual(rot["total"], 1)
        self.assertEqual(rot["mesmo_provedor"], 1)
        self.assertEqual(rot["itens"][0]["de"], ["203.0.113.1"])
        self.assertEqual(rot["itens"][0]["para"], ["198.51.100.9"])
        # postura: b (host 200→403) e e2 (endpoint 403→200)
        self.assertEqual(d["postura"]["total"], 2)
        # TLS: a trocou emissor; b vence em ~10 dias
        self.assertEqual(d["tls"]["trocados"]["total"], 1)
        self.assertEqual(d["tls"]["trocados"]["itens"][0]["para"], "CN=New")
        self.assertEqual(d["tls"]["vencendo"]["total"], 1)
        self.assertLessEqual(abs(d["tls"]["vencendo"]["itens"][0]["dias"] - 10), 1)
        # stack: a trocou tech nginx→apache
        self.assertEqual(d["stack"]["total"], 1)
        # superfície medida: e4 vivo (kind api); e5 histórico conta à parte
        med = d["medida"]
        self.assertEqual(med["novos_vivos"], 1)
        self.assertEqual(med["historicos"], 1)
        self.assertEqual(med["kinds"], {"api": 1})
        # ruído contado, nunca escondido
        r = d["ruido"]
        self.assertEqual(r["chunks_bundle"], 1)
        self.assertEqual(r["fonte_descoberta"], 1)
        self.assertEqual(r["novos_sem_dns"], 1)
        self.assertEqual(r["desaparecidos_sem_dns"], 0)
        self.assertEqual(r["caminhos_historicos"], 1)
        # veredito: houve perda (d) → não estável; números batem com as classes
        v = d["veredito"]
        self.assertFalse(v["estavel"])
        self.assertEqual(v["medidos_ambas"], 3)
        self.assertIn("1 não foram redescobertos", v["texto"])
        self.assertIn("2 flips de status HTTP", v["texto"])

    def test_par_identico_e_tudo_estavel(self) -> None:
        """Uma rodada contra ela mesma: ambiente estável, zero movimento."""
        d = digest_par(self.conn, self.de, self.de)
        self.assertTrue(d["veredito"]["estavel"])
        self.assertEqual(d["superficie_nova"]["total"], 0)
        self.assertEqual(d["superficie_perdida"]["virou"]["total"], 0)
        self.assertEqual(d["superficie_perdida"]["nao_redescoberto"]["total"], 0)
        self.assertEqual(d["rotacao"]["total"], 0)
        self.assertEqual(d["postura"]["total"], 0)
        self.assertEqual(d["medida"]["novos_vivos"], 0)
        self.assertEqual(d["medida"]["historicos"], 0)


if __name__ == "__main__":
    unittest.main()