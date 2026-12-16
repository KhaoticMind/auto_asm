#!/usr/bin/env python3
"""dnsx falso, para testes offline.

Lê:
  * `-l <arquivo>` — lista de hosts a resolver
  * `ASM_FAKE_DIR/dnsx.tsv`    — `host<TAB>{json}` respostas por host
  * `ASM_FAKE_DIR/wildcard.tsv`— `sufixo<TAB>{"ip":...}` zona com wildcard

Hosts sem resposta no mapa não são emitidos (igual ao dnsx real).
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
        if not blob.strip():
            continue
        out[host.strip().lower()] = json.loads(blob)
    return out


# flags de tipo que o dnsx recebe; o MODO é o conjunto pedido, não a presença de uma flag.
# Armadilha que este fake já caiu: `-soa` também faz parte de `dnsx_types`, então um passo de
# DNS normal (`-a -aaaa -cname -ns -mx -txt -soa -caa`) era servido como se fosse "modo SOA" —
# e o fake respondia VAZIO, fazendo o pipeline parecer quebrado. O teste E2E pegou na hora.
FLAGS_TIPO = ("-a", "-aaaa", "-cname", "-ns", "-mx", "-txt", "-soa", "-caa", "-ptr", "-axfr")


def _tipos_pedidos() -> set[str]:
    return {f for f in FLAGS_TIPO if f in sys.argv}


def main() -> int:
    if "-version" in sys.argv or "--version" in sys.argv:
        print("fake-dnsx v1.0.0")
        return 0
    tipos = _tipos_pedidos()

    # modo SOA: responde a partir de `soa.tsv` (zona<TAB>servidor_autoritativo)
    if tipos == {"-soa"}:
        args = sys.argv[1:]
        caminho = Path(args[args.index("-l") + 1]) if "-l" in args else None
        mapa: dict[str, str] = {}
        arq = Path(os.environ.get("ASM_FAKE_DIR", ".")) / "soa.tsv"
        if arq.exists():
            for linha in arq.read_text(encoding="utf-8").splitlines():
                if not linha.strip() or linha.lstrip().startswith("#"):
                    continue
                zona, _, servidor = linha.partition("\t")
                if servidor.strip():
                    mapa[zona.strip().lower()] = servidor.strip()
        alvos = [l.strip() for l in caminho.read_text().splitlines() if l.strip()] if caminho else []
        for zona in alvos:
            servidor = mapa.get(zona.lower())
            if servidor:
                print(json.dumps({"host": zona, "soa": [servidor], "status_code": "NOERROR"}))
        return 0

    # modo AXFR: responde a partir de `axfr.tsv` (zona<TAB>nome_na_zona...) — só se PERMITIDO
    if tipos == {"-axfr"}:
        args = sys.argv[1:]
        caminho = Path(args[args.index("-l") + 1]) if "-l" in args else None
        arq = Path(os.environ.get("ASM_FAKE_DIR", ".")) / "axfr.tsv"
        mapa: dict[str, list[str]] = {}
        if arq.exists():
            for linha in arq.read_text(encoding="utf-8").splitlines():
                if not linha.strip() or linha.lstrip().startswith("#"):
                    continue
                zona, _, nome = linha.partition("\t")
                if nome.strip():
                    mapa.setdefault(zona.strip().lower(), []).append(nome.strip())
        alvos = [l.strip() for l in caminho.read_text().splitlines() if l.strip()] if caminho else []
        for zona in alvos:
            for nome in mapa.get(zona.lower(), []):
                print(json.dumps({"host": zona, "hostname": nome, "status_code": "NOERROR"}))
        return 0

    # modo PTR: responde a partir de `ptr.tsv` (ip<TAB>nome), como o dnsx real com `-ptr`
    if tipos == {"-ptr"}:
        args = sys.argv[1:]
        caminho = Path(args[args.index("-l") + 1]) if "-l" in args else None
        mapa: dict[str, str] = {}
        arq = Path(os.environ.get("ASM_FAKE_DIR", ".")) / "ptr.tsv"
        if arq.exists():
            for linha in arq.read_text(encoding="utf-8").splitlines():
                if not linha.strip() or linha.lstrip().startswith("#"):
                    continue
                ip, _, nome = linha.partition("\t")
                if nome.strip():
                    mapa[ip.strip()] = nome.strip()
        alvos = [l.strip() for l in caminho.read_text().splitlines() if l.strip()] if caminho else []
        for ip in alvos:
            nome = mapa.get(ip)
            if not nome:
                continue
            print(json.dumps({"host": ip, "ptr": [nome], "status_code": "NOERROR"}))
        return 0

    args = sys.argv[1:]
    inputs: list[str] = []
    if "-l" in args:
        list_path = Path(args[args.index("-l") + 1])
        inputs = [line.strip() for line in list_path.read_text().splitlines() if line.strip()]

    fake_dir = Path(os.environ.get("ASM_FAKE_DIR", "."))
    mapping = read_map(fake_dir / "dnsx.tsv")
    wildcard = read_map(fake_dir / "wildcard.tsv")

    for raw in inputs:
        host = raw.strip().lower()
        record = mapping.get(host)
        if record is None and host.startswith("asm-wild-"):
            for suffix, rule in wildcard.items():
                if host.endswith(suffix):
                    record = {"a": [rule["ip"]]} if "ip" in rule else {"cname": [rule["cname"]]}
                    break
        if record is None:
            continue
        payload = {"host": host, "status_code": "NOERROR", "ttl": 300}
        payload.update(record)
        print(json.dumps(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
