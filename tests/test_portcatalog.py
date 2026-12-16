"""Catálogo de portas: política VERSIONADA, não default de ferramenta.

`/etc/services` varia por máquina e está congelado em ~2004; `nmap --top-ports` muda entre
versões do binário. A lista de portas é parte da identidade da medição, então mora em código.
"""

from __future__ import annotations

import unittest

from asm.portcatalog import AMPLIADO, CATALOG_VERSION, CORE, GROUPS, MODERNO, describe, resolve


class PortCatalogTest(unittest.TestCase):
    def test_grupos_nao_se_sobrepoem_e_sao_ordenados(self) -> None:
        for nome, grupo in GROUPS.items():
            self.assertEqual(list(grupo), sorted(set(grupo)), nome)
            self.assertTrue(all(1 <= p <= 65535 for p in grupo), nome)
        for a, b in (("core", "moderno"), ("core", "ampliado"), ("moderno", "ampliado")):
            self.assertEqual(set(GROUPS[a]) & set(GROUPS[b]), set(), f"{a} x {b}")

    def test_moderno_cobre_o_que_o_etc_services_nao_tem(self) -> None:
        """MongoDB, Elasticsearch, memcached, Docker, k8s… — o que mais aparece hoje."""
        for porta in (27017, 27018, 9200, 9300, 11211, 2375, 2376, 6443, 8500, 2181, 9092, 50051):
            self.assertIn(porta, MODERNO, porta)
            self.assertNotIn(porta, CORE, porta)

    def test_resolve_junta_grupos_sem_repetir(self) -> None:
        self.assertEqual(resolve("core,moderno"), sorted(set(CORE) | set(MODERNO)))
        self.assertEqual(resolve(None), sorted(set(CORE) | set(MODERNO)))   # default do projeto
        self.assertEqual(len(resolve("core")), len(CORE))
        self.assertEqual(len(resolve("core,moderno,ampliado")), len(set(CORE) | set(MODERNO) | set(AMPLIADO)))
        self.assertEqual(resolve("full"), list(range(1, 65536)))

    def test_grupo_desconhecido_e_erro(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            resolve("core,inexistente")
        self.assertIn("inexistente", str(ctx.exception))

    def test_describe_diz_a_versao_e_o_tamanho(self) -> None:
        texto = describe("core,moderno")
        self.assertIn(CATALOG_VERSION, texto)
        self.assertIn(str(len(CORE)), texto)
        self.assertIn(str(len(resolve("core,moderno"))), texto)


if __name__ == "__main__":
    unittest.main()
