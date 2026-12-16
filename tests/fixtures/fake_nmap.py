#!/usr/bin/env python3
"""nmap falso, para testes offline. Dois modos, escolhidos pelo argv:

* **serviço** (`-p <uma porta>`) — lê `ASM_FAKE_DIR/services.tsv`:
  `ip<TAB>porta<TAB>nome<TAB>produto<TAB>versao`.
* **varredura por bloco** (`-p a,b,c...` com vírgula) — lê `ASM_FAKE_DIR/sweep.tsv`:
  `ip<TAB>porta<TAB>estado<TAB>motivo<TAB>serviço`; linha ausente vira `extraports filtered`
  (como o nmap real agrupa estados coincidentes). Se existir `ASM_FAKE_DIR/sweep_truncado`,
  emite XML QUEBRADO — o caso que o bloco pequeno existe para limitar.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from xml.sax.saxutils import escape


def read_map(path: Path) -> dict[tuple[str, str], dict]:
    out: dict[tuple[str, str], dict] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = [p.strip() for p in line.split("\t")]
        if len(parts) < 3:
            continue
        out[(parts[0], parts[1])] = {
            "name": parts[2],
            "product": parts[3] if len(parts) > 3 else "",
            "version": parts[4] if len(parts) > 4 else "",
        }
    return out


def _ler_sweep(path: Path) -> dict[str, list[tuple[str, str, str, str]]]:
    out: dict[str, list[tuple[str, str, str, str]]] = {}
    if not path.exists():
        return out
    for linha in path.read_text(encoding="utf-8").splitlines():
        if not linha.strip() or linha.lstrip().startswith("#"):
            continue
        partes = [p.strip() for p in linha.split("\t")]
        if len(partes) < 3:
            continue
        out.setdefault(partes[0], []).append(
            (
                partes[1],
                partes[2],
                partes[3] if len(partes) > 3 else "",
                partes[4] if len(partes) > 4 else "",
            )
        )
    return out


def _sweep(ips: list[str], pasta: Path, total_portas: int) -> int:
    """Modo varredura: várias portas por host + grupos de estado + truncamento opcional."""
    mapa = _ler_sweep(pasta / "sweep.tsv")
    print('<?xml version="1.0"?>')
    print('<nmaprun scanner="nmap" args="fake-sweep">')
    for ip in ips:
        if (pasta / "sweep_incompleto").exists() and ip == ips[-1]:
            continue
        portas = mapa.get(ip, [])
        corpo = []
        filtradas = total_portas - len(portas)
        for porta, estado, motivo, servico in portas:
            svc = f'<service name="{escape(servico)}"/>' if servico else ""
            corpo.append(
                f'<port protocol="tcp" portid="{escape(porta)}">'
                f'<state state="{escape(estado)}" reason="{escape(motivo)}"/>{svc}</port>'
            )
        if filtradas > 0:
            corpo.append(
                f'<extraports state="filtered" count="{filtradas}">'
                f'<extrareasons reason="no-response" count="{filtradas}"/></extraports>'
            )
        print(
            f'<host><address addr="{escape(ip)}" addrtype="ipv4"/>'
            f'<ports>{"".join(corpo)}</ports></host>'
        )
    if (pasta / "sweep_truncado").exists():
        print("<host><address addr=")      # XML quebrado de propósito
        return 0
    print("</nmaprun>")
    return 0


def main() -> int:
    if "-version" in sys.argv or "--version" in sys.argv:
        print("fake-nmap v1.0.0")
        return 0
    args = sys.argv[1:]
    port = args[args.index("-p") + 1] if "-p" in args else "0"
    ips: list[str] = []
    if "-iL" in args:
        list_path = Path(args[args.index("-iL") + 1])
        ips = [line.strip() for line in list_path.read_text().splitlines() if line.strip()]
    if "," in port or port == "1-65535":      # varredura por bloco
        total = 65535 if port == "1-65535" else len(port.split(","))
        return _sweep(ips, Path(os.environ.get("ASM_FAKE_DIR", ".")), total)

    mapping = read_map(Path(os.environ.get("ASM_FAKE_DIR", ".")) / "services.tsv")
    hosts_xml = []
    for ip in ips:
        info = mapping.get((ip, port))
        if not info:
            hosts_xml.append(f'<host><address addr="{escape(ip)}" addrtype="ipv4"/>'
                             f'<ports></ports></host>')
            continue
        svc = f'<service name="{escape(info["name"])}"'
        if info["product"]:
            svc += f' product="{escape(info["product"])}"'
        if info["version"]:
            svc += f' version="{escape(info["version"])}"'
        svc += "></service>"
        hosts_xml.append(
            f'<host><address addr="{escape(ip)}" addrtype="ipv4"/><ports>'
            f'<port protocol="tcp" portid="{escape(port)}">'
            f'<state state="open" reason="syn-ack"/>{svc}</port></ports></host>'
        )
    print('<?xml version="1.0"?>')
    print('<nmaprun scanner="nmap" args="fake">')
    print("\n".join(hosts_xml))
    print("</nmaprun>")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
