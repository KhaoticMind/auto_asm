#!/usr/bin/env python3
"""subfinder falso, para testes offline. Emite o fixture indicado por ASM_FAKE_DIR."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def main() -> int:
    if "-version" in sys.argv or "--version" in sys.argv:
        print("fake-subfinder v1.0.0")
        return 0
    fake_dir = Path(os.environ.get("ASM_FAKE_DIR", "."))
    fixture = fake_dir / "subfinder.jsonl"
    if fixture.exists():
        sys.stdout.write(fixture.read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
