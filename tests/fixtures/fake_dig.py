#!/usr/bin/env python3
"""dig falso, para testes offline (dnssec_walk).

Lê `ASM_FAKE_DIR/dig.json` = `{"<nome> <TIPO>": "<stdout bruto>"}` e devolve o stdout da
chave correspondente. A consulta de prova usa um rótulo ALEATÓRIO (`asm-nao-existe-<hex>`),
que nenhum fixture pode prever: para ela, a chave é `"prova:<zona>"`.

Serve o `dnssec_walk`: DNSKEY do apex, prova NSEC/NSEC3 e os passos da corrente.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

TIPOS = ("DNSKEY", "NSEC", "NSEC3", "DS", "A", "TXT")
PROVA = "asm-nao-existe-"


def _zona_de(nome: str) -> str:
    partes = nome.split(".")
    return ".".join(partes[1:]) if len(partes) > 1 else nome


def main() -> int:
    argv = sys.argv[1:]
    if any(a in ("-v", "-version", "--version") for a in argv):
        print("DiG 9.18.28 (fake)")
        return 0

    nome = tipo = ""
    for arg in argv:
        if arg.startswith(("@", "+")):
            continue
        if arg.upper() in TIPOS:
            tipo = arg.upper()
            continue
        if not nome:
            nome = arg.rstrip(".").lower()
    if not nome:
        return 0
    tipo = tipo or "A"

    mapa: dict[str, str] = {}
    caminho = Path(os.environ.get("ASM_FAKE_DIR", "")) / "dig.json"
    if caminho.exists():
        mapa = json.loads(caminho.read_text(encoding="utf-8"))

    if nome.startswith(PROVA):
        chave = f"prova:{_zona_de(nome)}"
    else:
        chave = f"{nome} {tipo}"
    texto = mapa.get(chave) or mapa.get(chave.lower()) or ""
    if texto and not texto.endswith("\n"):
        texto += "\n"
    sys.stdout.write(texto)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
