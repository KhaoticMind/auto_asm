#!/usr/bin/env python3
"""tlsx falso, para testes offline. Emite o fixture `ASM_FAKE_DIR/tls.tsv`.

`tls.tsv`: `host:porta<TAB>{json}`. Entrada sem linha no mapa não emite nada
(host sem TLS, igual ao tlsx real).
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
        target, _, blob = line.partition("\t")
        if blob.strip():
            out[target.strip().lower()] = json.loads(blob)
    return out


def main() -> int:
    if "-version" in sys.argv or "--version" in sys.argv:
        print("fake-tlsx v1.0.0")
        return 0
    args = sys.argv[1:]
    inputs: list[str] = []
    if "-l" in args:
        list_path = Path(args[args.index("-l") + 1])
        inputs = [line.strip() for line in list_path.read_text().splitlines() if line.strip()]

    mapping = read_map(Path(os.environ.get("ASM_FAKE_DIR", ".")) / "tls.tsv")
    for raw in inputs:
        target = raw.strip().lower()
        record = mapping.get(target)
        if record is None:
            continue
        host, _, port = target.partition(":")
        payload = {
            "host": host,
            "port": port or "443",
            "probe_status": True,
            "tls_connection": "ctls",
        }
        payload.update(record)
        print(json.dumps(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
