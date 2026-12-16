#!/usr/bin/env python3
"""whatweb falso, para testes offline. Emite o fixture `ASM_FAKE_DIR/web.tsv`.

O WhatWeb real recebe `-i <arquivo>` e escreve JSON em `--log-json=/dev/stdout`: um array
com um objeto por alvo (`[`, um objeto por linha, `,`, `]`). O fake reproduz a FORMA (é o
que o parser precisa tolerar), com `plugins` no vocabulário do WhatWeb (`JQuery`, `PHP`…).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def read_map(path: Path) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        host, _, blob = line.partition("\t")
        if blob.strip():
            out[host.strip().lower()] = json.loads(blob)
    return out


def main() -> int:
    if "-version" in sys.argv or "--version" in sys.argv:
        print("fake-whatweb v1.0.0")
        return 0
    args = sys.argv[1:]
    inputs: list[str] = []
    if "-i" in args:
        list_path = Path(args[args.index("-i") + 1])
        inputs = [ln.strip() for ln in list_path.read_text().splitlines() if ln.strip()]

    mapping = read_map(Path(os.environ.get("ASM_FAKE_DIR", ".")) / "web.tsv")
    print("[")
    primeiro = True
    for url in inputs:
        baixa = url.strip().lower()
        resto = baixa.split("://", 1)[1] if "://" in baixa else baixa
        sem_caminho, _, caminho = resto.partition("/")
        candidatos = [baixa, resto] + ([sem_caminho, sem_caminho.split(":")[0]] if not caminho else [])
        record = next((mapping[c] for c in candidatos if c in mapping), None)
        if record is None:
            continue
        plugins = record.get("whatweb")
        if plugins is None:
            # sem fixture explícita, deriva do `tech` (nome[:versão]) para o caso simples
            plugins = {}
            for tech in record.get("tech") or []:
                nome, _, versao = str(tech).partition(":")
                plugins[nome] = {"version": [versao]} if versao else {}
            if record.get("webserver"):
                plugins["HTTPServer"] = {"string": [str(record["webserver"])]}
        if not primeiro:
            print(",")
        primeiro = False
        print(json.dumps({
            "target": url,
            "http_status": record.get("status_code", 200),
            "plugins": plugins,
        }))
    print("]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
