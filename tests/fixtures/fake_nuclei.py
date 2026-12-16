#!/usr/bin/env python3
"""nuclei falso, para testes offline. Emite o fixture `ASM_FAKE_DIR/nuclei.jsonl`.

Cada linha é um achado no formato do nuclei (`template-id`, `info`, `matched-at`).
Só emite achados cujo HOST apareça na lista de alvos recebida (como o real, que só
reporta o que testou).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit


def main() -> int:
    if "-version" in sys.argv or "--version" in sys.argv:
        print("fake-nuclei v1.0.0")
        return 0
    if "-stats" in sys.argv:          # progresso vai para stderr no real
        print("[INF] Templates loaded: 2", file=sys.stderr)
    args = sys.argv[1:]
    alvos: list[str] = []
    if "-l" in args:
        caminho = Path(args[args.index("-l") + 1])
        alvos = [ln.strip() for ln in caminho.read_text().splitlines() if ln.strip()]
    hosts = {urlsplit(a).hostname for a in alvos}
    hosts = {h for h in hosts if h}

    fixture = Path(os.environ.get("ASM_FAKE_DIR", ".")) / "nuclei.jsonl"
    if not fixture.exists():
        return 0
    for linha in fixture.read_text(encoding="utf-8").splitlines():
        if not linha.strip():
            continue
        obj = json.loads(linha)
        host = urlsplit(obj.get("matched-at") or obj.get("host") or "").hostname
        if host in hosts:
            print(json.dumps(obj))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
