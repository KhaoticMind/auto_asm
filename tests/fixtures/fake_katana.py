#!/usr/bin/env python3
"""katana falso, para testes offline. Emite o fixture `ASM_FAKE_DIR/endpoints.jsonl`.

Cada linha é um objeto no formato do katana:
`{"request": {"endpoint": URL, "attribute": "..."}, "response": {"status_code": N}}`.
Só emite entradas cujo HOST apareça na lista de sementes recebida (como o real, que
crawla a partir das sementes).
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit


def main() -> int:
    if "-version" in sys.argv or "--version" in sys.argv:
        print("fake-katana v1.0.0")
        return 0
    args = sys.argv[1:]
    sementes: list[str] = []
    caminho_lista = None
    for flag in ("-list", "-u"):
        if flag in args:
            valor = args[args.index(flag) + 1]
            arquivo = Path(valor)
            if arquivo.exists():
                caminho_lista = arquivo
            sementes.append(valor)
    if caminho_lista is not None:
        sementes = [
            linha.strip()
            for linha in caminho_lista.read_text(encoding="utf-8").splitlines()
            if linha.strip()
        ]
    hosts = {urlsplit(s if "://" in s else f"//{s}").hostname for s in sementes}
    hosts = {h for h in hosts if h}

    pasta = Path(os.environ.get("ASM_FAKE_DIR", "."))
    sem_filtro = (pasta / "endpoints.all").exists()
    fixture = pasta / "endpoints.jsonl"
    # `katana_sleep` (segundos) atrasa a resposta: exercita o orçamento da fila justa
    # (D86) de forma determinística, sem depender de rede nem de ferramentas reais.
    sleep_file = pasta / "katana_sleep"
    if sleep_file.exists():
        try:
            time.sleep(max(0.0, float(sleep_file.read_text().strip())))
        except ValueError:
            pass
    if not fixture.exists():
        return 0
    for linha in fixture.read_text(encoding="utf-8").splitlines():
        if not linha.strip():
            continue
        obj = json.loads(linha)
        url = (obj.get("request") or {}).get("endpoint") or obj.get("endpoint") or ""
        host = urlsplit(url).hostname
        # `endpoints.all` desliga o filtro por semente: serve para testar o filtro de
        # ESCOPO do coletor (cross-domain que o crawl pode reportar)
        if sem_filtro or host in hosts:
            print(json.dumps(obj))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
