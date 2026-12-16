"""Portas que merecem prioridade de análise.

Fica em módulo próprio porque é usado por três lugares e **não** é fato observado:
o coletor marca (conveniência) e o relatório **deriva** (verdade), de modo que rodadas
já coletadas ganham a classificação sem recoleta.
"""

from __future__ import annotations

SENSITIVE_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios",
    389: "ldap",
    445: "smb",
    512: "rexec",
    513: "rlogin",
    636: "ldaps",
    873: "rsync",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    2375: "docker",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    5601: "kibana",
    5900: "vnc",
    5985: "winrm",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    9200: "elastic",
    11211: "memcached",
    27017: "mongodb",
}


def sensitive_label(port: int) -> str | None:
    return SENSITIVE_PORTS.get(int(port))
