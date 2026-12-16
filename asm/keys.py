"""Canonicalização de identificadores de ativos.

O `entity_key` é a identidade estável de um ativo dentro do banco. Ele precisa ser
determinístico: a mesma coisa descoberta por ferramentas diferentes, com grafias
diferentes (`WWW.Example.COM.`, `www.example.com`, punycode), tem que virar a mesma
chave — senão o diff entre rodadas vira ruído.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable

ENTITY_TYPES = ("domain", "host", "ip", "service", "endpoint")

_IPV4_LIKE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def canon_label(value: str) -> str:
    """Normaliza rótulo/valor textual genérico."""
    return (value or "").strip().strip("\"'").strip()


def _sem_url(value: str) -> str:
    """Extrai a parte de host de uma URL completa (`https://h:8443/a?b=1` -> `h:8443`).

    Coletor que recebe URL não deve ter de pré-processar: o canônico aceita as duas
    formas. Sem isto, `canon_host("https://x")` devolvia `https` — e o alvo era
    silenciosamente descartado por "fora do escopo".
    """
    v = value
    if "://" in v:
        v = v.split("://", 1)[1]
    if v.startswith("["):                      # [::1]:8443/caminho
        fim = v.find("]")
        return v[: fim + 1] + (v[fim + 1 :].split("/", 1)[0] if fim > 0 else "")
    return v.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]


def canon_domain(value: str) -> str:
    """Normaliza um domínio: minúsculo, sem ponto final, sem porta, em punycode.

    Aceita nome solto ou URL completa (`https://www.x.com/a` -> `www.x.com`).
    """
    v = canon_label(_sem_url(value)).lower().rstrip(".")
    if v.startswith("*."):  # wildcard de fonte passiva
        v = v[2:]
    if v.startswith("[") and "]" in v:  # literal IPv6: domínio não tem colchete
        v = v[1 : v.index("]")]
    elif ":" in v:  # remove porta eventual (`example.com:443`)
        v = v.split(":", 1)[0]
    if not v:
        return ""
    try:
        return v.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return v


def canon_host(value: str) -> str:
    """Normaliza um host (FQDN, IP literal ou URL completa)."""
    v = canon_label(_sem_url(value)).lower().rstrip(".")
    if v.startswith("*."):
        v = v[2:]
    if v.startswith("[") and "]" in v:  # [::1]:443
        v = v[1 : v.index("]")]
    elif not _IPV4_LIKE.match(v) and v.count(":") == 1:
        v = v.split(":", 1)[0]
    if not v:
        return ""
    if _IPV4_LIKE.match(v) or ":" in v:
        try:
            return canon_ip(v)
        except ValueError:
            return v
    try:
        return v.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return v


def canon_ip(value: str) -> str:
    """Normaliza um IP (remove zona, comprime IPv6, desfaz IPv4-mapped)."""
    v = canon_label(value).lower().strip("[]")
    if "%" in v:  # fe80::1%eth0
        v = v.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(v)
    except ValueError as exc:
        raise ValueError(f"IP inválido: {value!r}") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)


def domain_key(domain: str) -> str:
    return f"domain:{canon_domain(domain)}"


def host_key(host: str) -> str:
    return f"host:{canon_host(host)}"


def ip_key(ip: str) -> str:
    return f"ip:{canon_ip(ip)}"


def service_key(ip: str, port: int, proto: str = "tcp") -> str:
    return f"service:{canon_ip(ip)}:{int(port)}/{proto.lower()}"


def canon_path(value: str) -> str:
    """Normaliza um caminho de URL para virar chave de endpoint.

    Regras (e o porquê de cada uma):

    * **descarta** query e fragmento — `?utm=x` e `#topo` não são rotas;
    * aceita URL completa (`https://h/a?b=1`) e extrai só o caminho — coletores recebem
      URL e não devem pré-processar;
    * **resolve** `.` e `..` (`/a/../b` == `/b`) e colapsa barras repetidas (`//a` == `/a`);
    * **remove** a barra final (`/a/b/` == `/a/b`): frameworks tratam as duas formas como
      a mesma rota na maioria dos casos, e manter as duas dobraria o diff por churn de link.
      Se um dia importar a diferença, o coletor registra o valor bruto como fato (`path_raw`);
    * **preserva a caixa**: caminho é *case-sensitive* — `/API` e `/api` podem ser rotas
      diferentes, e normalizar seria inventar equivalência.
    """
    v = canon_label(value)
    if not v:
        return "/"
    if "://" in v:
        resto = v.split("://", 1)[1]
        v = resto[resto.index("/") :] if "/" in resto else "/"
    v = v.split("#", 1)[0].split("?", 1)[0]
    if not v.startswith("/"):
        v = "/" + v
    partes: list[str] = []
    for parte in v.split("/"):
        if parte in ("", "."):
            continue
        if parte == "..":
            if partes:
                partes.pop()
            continue
        partes.append(parte)
    caminho = "/" + "/".join(partes)
    return caminho.rstrip("/") or "/"


def endpoint_key(host: str, path: str = "/", port: int | str | None = None) -> str:
    """Chave de um **caminho** num host (opcionalmente numa porta).

    A escada de endereçamento é uma só, e a chave diz qual degrau foi endereçado:

        ip:1.2.3.4                       endereço de rede
        service:1.2.3.4:443/tcp          porta num IP (sem nome)
        host:www.x.com                   nome
        service:www.x.com:22/tcp         serviço num nome (ssh/ftp: sem caminho)
        endpoint:www.x.com/api/v1        caminho num nome (HTTP)
        endpoint:www.x.com:8443/api/v1   caminho num nome:porta

    Porta só entra na chave quando **não** é 80/443; o esquema (http/https) é fato, não
    chave — dois esquemas no mesmo caminho são o mesmo objeto de aplicação.
    IPv6 literal sai entre colchetes (`endpoint:[2001:db8::1]:8443/api`) para a chave
    continuar parseável.
    """
    h = canon_host(host)
    p = canon_path(path)
    texto_porta = str(port or "").strip()
    inclui_porta = texto_porta.isdigit() and int(texto_porta) not in (80, 443)
    base = f"[{h}]" if ":" in h and not h.startswith("[") else h
    if inclui_porta:
        base = f"{base}:{int(texto_porta)}"
    return f"endpoint:{base}{p}"


def split_endpoint(label: str) -> tuple[str, int | None, str]:
    """`www.x.com:8443/api/v1` -> `('www.x.com', 8443, '/api/v1')` (inverso de `endpoint_key`)."""
    resto = (label or "").strip()
    host, porta = resto, None
    if resto.startswith("["):
        fim = resto.find("]")
        host = canon_host(resto[1:fim])
        cauda = resto[fim + 1 :]
    else:
        corte = resto.find("/")
        cabeca = resto[:corte] if corte >= 0 else resto
        cauda = resto[corte:] if corte >= 0 else "/"
        if ":" in cabeca:
            candidato_host, _, candidata_porta = cabeca.rpartition(":")
            if candidata_porta.isdigit():
                host, porta = canon_host(candidato_host), int(candidata_porta)
            else:
                host = canon_host(cabeca)
        else:
            host = canon_host(cabeca)
    if cauda.startswith(":"):
        corte = cauda.find("/")
        numero = cauda[1:corte] if corte >= 0 else cauda[1:]
        if numero.isdigit():
            porta = int(numero)
        cauda = cauda[corte:] if corte >= 0 else "/"
    return host, porta, canon_path(cauda)


def split_key(entity_key: str) -> tuple[str, str]:
    """`host:www.x.com` -> `('host', 'www.x.com')`."""
    if ":" not in entity_key:
        return "", entity_key
    etype, label = entity_key.split(":", 1)
    return etype, label


def is_under(host: str, domain: str) -> bool:
    """True se `host` é o domínio ou está abaixo dele (comparação por rótulo)."""
    h, d = canon_domain(host), canon_domain(domain)
    if not h or not d:
        return False
    return h == d or h.endswith("." + d)


def root_domain_for(host: str, known_domains: Iterable[str]) -> str:
    """Atribui o domínio-raiz do escopo mais específico que contém `host`.

    Fallback (sem PSL): os dois últimos rótulos — aproximação documentada, usada
    apenas quando o host não pertence a nenhum domínio do escopo.
    """
    h = canon_domain(host)
    candidates = [canon_domain(d) for d in known_domains if d]
    matches = [d for d in candidates if is_under(h, d)]
    if matches:
        return max(matches, key=len)
    parts = h.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else h
