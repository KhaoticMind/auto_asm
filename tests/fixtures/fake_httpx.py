#!/usr/bin/env python3
"""httpx falso, para testes offline. Emite o fixture `ASM_FAKE_DIR/web.tsv`.

`web.tsv`: `host<TAB>{json}` — a chave é o host que aparece na entrada (`-l`).
Host sem linha no mapa não responde (igual ao httpx real para host fora do ar),
a menos que o JSON do mapa traga `"failed": true`.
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
        print("fake-httpx v1.0.0")
        return 0
    args = sys.argv[1:]
    inputs: list[str] = []
    if "-l" in args:
        list_path = Path(args[args.index("-l") + 1])
        inputs = [line.strip() for line in list_path.read_text().splitlines() if line.strip()]

    mapping = read_map(Path(os.environ.get("ASM_FAKE_DIR", ".")) / "web.tsv")
    for raw in inputs:
        chave = raw.strip()
        baixa = chave.lower()
        # A chave do fixture pode ser o host (`www.x.com`), `host:porta` ou a URL completa.
        # URL COM caminho só casa por igualdade: cair para a chave do host faria `/sumiu`
        # devolver o 200 do `/` — falso positivo no fixture (e foi o que mascarou o caso
        # "endpoint sem medição" na classificação).
        candidatos = [baixa]
        if "://" in baixa:
            resto = baixa.split("://", 1)[1]
            sem_caminho, _, caminho = resto.partition("/")
            candidatos.append(resto)
            if not caminho:
                candidatos += [sem_caminho, sem_caminho.split(":")[0]]
        record = next((mapping[c] for c in candidatos if c in mapping), None)
        if record is None:
            continue
        host = candidatos[-1].split(":")[0] if "://" in baixa else baixa.split(":")[0]
        payload = {"input": chave, "host": host, "failed": False}
        payload.update(record)
        print(json.dumps(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
