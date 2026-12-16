"""Guarda contra uma classe de bug que já entrou duas vezes: JOIN por auto-comparação.

`JOIN entities e ON o.entity_key = o.entity_key` é sempre verdadeiro -> **produto
cartesiano silencioso**. Já produziu 2317 "hosts" a partir de 898 (alvos inexistentes,
10 min de varredura perdidos) e, na segunda vez, atribuiu uma porta aberta ao host errado
(de outro escopo) no relatório.

Este teste é estático de propósito: nenhum teste funcional pegou o bug nas duas vezes.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ASM_DIR = Path(__file__).resolve().parent.parent / "asm"

# `algo.entity_key = algo.entity_key` (mesmo alias dos dois lados) dentro de JOIN/ON ou WHERE
SELF_COMPARE = re.compile(
    r"\b(?P<alias>[a-z_][a-z0-9_]*)\.entity_key\s*=\s*(?P=alias)\.entity_key\b"
)


class SqlHygieneTest(unittest.TestCase):
    def test_no_self_comparison_join(self) -> None:
        offenders: list[str] = []
        for path in sorted(ASM_DIR.rglob("*.py")):
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if SELF_COMPARE.search(line):
                    offenders.append(f"{path.relative_to(ASM_DIR.parent)}:{lineno}: {line.strip()}")
        self.assertEqual(
            offenders,
            [],
            "JOIN por auto-comparacao (produto cartesiano). Corrija para "
            "`e.entity_key = o.entity_key`:\n" + "\n".join(offenders),
        )

    def test_join_between_observations_and_entities_uses_both_aliases(self) -> None:
        """Toda consulta que junta `run_observations` com `entities` deve comparar os dois."""
        pattern = re.compile(r"JOIN\s+entities\s+e\s+ON\s+([^\n\"]+)")
        for path in sorted(ASM_DIR.rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            for match in pattern.finditer(text):
                condition = match.group(1)
                self.assertIn(
                    "o.entity_key",
                    condition,
                    f"{path.name}: JOIN sem `o.entity_key`: {condition!r}",
                )
                self.assertIn(
                    "e.entity_key",
                    condition,
                    f"{path.name}: JOIN sem `e.entity_key`: {condition!r}",
                )


if __name__ == "__main__":
    unittest.main()
