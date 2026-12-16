#!/usr/bin/env python3
"""gau falso, para testes offline (wayback).

Lê `ASM_FAKE_DIR/gau.jsonl` (uma URL por linha, no formato `{"url": "..."}`) e devolve as
URLs que contêm o domínio pedido. O `gau` recebe o domínio em argv (não tem lista nem
stdin), então o fake resolve o último argumento que não é flag.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# flags que CONSOMEM o argumento seguinte (senão o valor vira "domínio")
COM_VALOR = {
    "--blacklist",
    "--config",
    "--fc",
    "--from",
    "--ft",
    "--mc",
    "--mt",
    "--o",
    "--proxy",
    "--providers",
    "--retries",
    "--threads",
    "--timeout",
    "--to",
}


def main() -> int:
    argv = sys.argv[1:]
    if any(a in ("--version", "-version") for a in argv):
        print("gau v2.2.4 (fake)")
        return 0

    dominio = ""
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in COM_VALOR:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        dominio = arg.lower()
        i += 1

    caminho = Path(os.environ.get("ASM_FAKE_DIR", "")) / "gau.jsonl"
    if not caminho.exists():
        return 0
    for linha in caminho.read_text(encoding="utf-8").splitlines():
        linha = linha.strip()
        if not linha:
            continue
        try:
            obj = json.loads(linha)
        except json.JSONDecodeError:
            continue
        url = str(obj.get("url") or "")
        if url and (not dominio or dominio in url.lower()):
            print(json.dumps({"url": url}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
