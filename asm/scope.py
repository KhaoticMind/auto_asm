"""Escopo e autorização — o guardrail mais importante da ferramenta.

Nada roda fora do escopo declarado, e nenhum passo ativo roda sem referência de
autorização (ROE) informada, salvo override explícito na linha de comando.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .keys import canon_domain, canon_host, canon_ip, is_under, root_domain_for


class ScopeError(Exception):
    """Escopo inválido ou violação de escopo."""


@dataclass
class Drop:
    """Alvo descartado, com motivo (auditoria)."""

    target: str
    reason: str


@dataclass(frozen=True)
class CidrGrant:
    """Faixa do escopo **com a procedência da autorização**.

    Regra estrutural do projeto: **escopo é declaração humana; dado só enriquece
    inventário.** Uma faixa derivada de SPF/ASN/PTR (inclusive de terceiros que enviam
    e-mail em nome do domínio!) pode ser registrada como fato, mas *não* pode virar
    alvo de varredura por conta própria. Por isso o espaço declarado só é varrido se
    cada faixa trouxer `authorized_by`.

    Faixa sem procedência continua valendo como **filtro** (restringe o que entra),
    porque restringir é seguro; o que ela não pode é **autorizar**.
    """

    range: str
    authorized_by: str = ""
    note: str = ""

    def __post_init__(self) -> None:
        raw = (self.range or "").strip()
        if not raw:
            raise ScopeError("faixa sem valor em `cidrs`")
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ScopeError(f"CIDR inválido: {raw!r} ({exc})") from exc
        object.__setattr__(self, "range", str(net))

    @property
    def network(self):
        return ipaddress.ip_network(self.range, strict=False)

    @property
    def authorized(self) -> bool:
        return bool((self.authorized_by or "").strip())

    def as_dict(self) -> dict:
        out = {"range": self.range, "authorized_by": (self.authorized_by or "").strip()}
        if (self.note or "").strip():
            out["note"] = self.note.strip()
        return out

    @classmethod
    def from_any(cls, item: object) -> "CidrGrant":
        """Aceita `"1.2.3.0/24"` (legado, sem procedência) ou o objeto com procedência."""
        if isinstance(item, CidrGrant):
            return item
        if isinstance(item, str):
            return cls(range=item)
        if isinstance(item, dict):
            unknown = sorted(set(item) - {"range", "cidr", "authorized_by", "note"})
            if unknown:
                raise ScopeError(f"chaves desconhecidas na faixa: {', '.join(unknown)}")
            rng = item.get("range") or item.get("cidr")
            if not rng:
                raise ScopeError("faixa sem `range` no escopo")
            return cls(
                range=str(rng),
                authorized_by=str(item.get("authorized_by") or ""),
                note=str(item.get("note") or ""),
            )
        raise ScopeError(f"faixa em formato não suportado: {item!r}")


@dataclass
class Scope:
    name: str
    domains: list[str] = field(default_factory=list)
    cidrs: list[str] = field(default_factory=list)
    exclude_cidrs: list[str] = field(default_factory=list)
    exclude_hosts: list[str] = field(default_factory=list)
    authorization_ref: str = ""
    tier_max: int = 1
    notes: str = ""
    allow_derived_ips: bool = False  # permite tier 1 em IPs descobertos via DNS fora dos CIDRs

    _networks: list = field(default_factory=list, repr=False, compare=False)
    _excl_networks: list = field(default_factory=list, repr=False, compare=False)
    grants: list = field(default_factory=list, repr=False, compare=False)

    # ------------------------------------------------------------------ construção

    def __post_init__(self) -> None:
        self.name = (self.name or "").strip()
        self.domains = [d for d in (canon_domain(d) for d in self.domains) if d]
        self.exclude_hosts = [canon_domain(h) for h in self.exclude_hosts]
        self.grants = [CidrGrant.from_any(c) for c in self.cidrs]
        self.cidrs = [g.range for g in self.grants]
        for grant in self.grants:
            self._networks.append(grant.network)
        for c in self.exclude_cidrs:
            self._excl_networks.append(ipaddress.ip_network(c, strict=False))
        self._validate()

    def _validate(self) -> None:
        if not self.name:
            raise ScopeError("escopo sem nome")
        if not self.domains and not self._networks:
            raise ScopeError("escopo vazio: informe ao menos um domínio ou CIDR")
        if not 0 <= int(self.tier_max) <= 3:
            raise ScopeError(f"tier_max inválido: {self.tier_max} (use 0..3)")

    @classmethod
    def from_dict(cls, data: dict) -> "Scope":
        known = {
            "name",
            "domains",
            "cidrs",
            "exclude_cidrs",
            "exclude_hosts",
            "authorization_ref",
            "tier_max",
            "notes",
            "allow_derived_ips",
        }
        unknown = sorted(set(data) - known - {"_comment"})
        if unknown:
            raise ScopeError(f"chaves desconhecidas no escopo: {', '.join(unknown)}")
        return cls(**{k: v for k, v in data.items() if k in known and not k.startswith("_")})

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        p = Path(path)
        if not p.exists():
            raise ScopeError(f"arquivo de escopo não encontrado: {p}")
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ScopeError(f"escopo inválido ({p}): {exc}") from exc
        scope = cls.from_dict(data)
        scope.source_path = str(p)  # type: ignore[attr-defined]
        return scope

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "authorization_ref": self.authorization_ref,
            "tier_max": int(self.tier_max),
            "domains": self.domains,
            "cidrs": [g.as_dict() for g in self.grants],
            "exclude_cidrs": self.exclude_cidrs,
            "exclude_hosts": self.exclude_hosts,
            "allow_derived_ips": bool(self.allow_derived_ips),
            "notes": self.notes,
        }

    def definition_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=False)

    def hash(self) -> str:
        return hashlib.sha256(self.definition_json().encode()).hexdigest()[:16]

    # ------------------------------------------------------------------ consultas

    def is_authorized(self) -> bool:
        return bool(self.authorization_ref.strip())

    def measurement_anchor(self) -> tuple[str, str, str]:
        """Entidade que recebe metadados de rodada mesmo em escopo só de rede."""
        if self.domains:
            domain = self.domains[0]
            return f"domain:{domain}", "domain", domain
        if self.cidrs:
            cidr = self.cidrs[0]
            return f"ipnet:{cidr}", "ip_network", cidr
        raise ScopeError("escopo sem domínio ou rede")

    def tier_allowed(self, tier: int) -> bool:
        return int(tier) <= int(self.tier_max)

    def is_excluded_pattern(self, host: str) -> bool:
        h = canon_domain(host)
        return any(
            fnmatch.fnmatch(h, p) or fnmatch.fnmatch("host:" + h, p)
            for p in self.exclude_hosts
        )

    def domain_in_scope(self, host: str) -> bool:
        """Aceita apenas hosts sob os domínios declarados (fora exclusões)."""
        if self.is_excluded_pattern(host):
            return False
        return any(is_under(host, d) for d in self.domains)

    def ip_in_scope(self, ip: str, *, derived: bool = False) -> bool:
        """IPs só entram no escopo por CIDR explícito.

        `derived=True` cobre o caso de IP resolvido a partir de um host do escopo:
        por padrão isso NÃO autoriza varredura de porta (CDN/IP de terceiro).
        """
        try:
            addr = ipaddress.ip_address(canon_ip(ip))
        except ValueError:
            return False
        if any(addr in n for n in self._excl_networks):
            return False
        if any(addr in n for n in self._networks):
            return True
        return bool(derived and self.allow_derived_ips and self._networks)

    def filter_hosts(self, hosts: Iterable[str]) -> tuple[list[str], list[Drop]]:
        kept, dropped = [], []
        seen = set()
        for raw in hosts:
            h = canon_host(raw)
            if not h or h in seen:
                continue
            seen.add(h)
            if self.is_excluded_pattern(h):
                dropped.append(Drop(h, "excluded_pattern"))
            elif not self.domain_in_scope(h):
                dropped.append(Drop(h, "out_of_scope"))
            else:
                kept.append(h)
        return kept, dropped

    def filter_ips(self, ips: Iterable[str], *, derived: bool = False) -> tuple[list[str], list[Drop]]:
        kept, dropped = [], []
        seen = set()
        for raw in ips:
            try:
                ip = canon_ip(raw)
            except ValueError:
                dropped.append(Drop(str(raw), "invalid_ip"))
                continue
            if ip in seen:
                continue
            seen.add(ip)
            if self.ip_in_scope(ip, derived=derived):
                kept.append(ip)
            else:
                dropped.append(Drop(ip, "out_of_scope"))
        return kept, dropped

    def root_domain(self, host: str) -> str:
        return root_domain_for(host, self.domains)

    # ------------------------------------------------------------------ autorização de varredura

    def unauthorized_cidrs(self) -> list[str]:
        """Faixas declaradas **sem** procedência de autorização."""
        return [g.range for g in self.grants if not g.authorized]

    def assert_scan_provenance(self) -> None:
        """Varredura de espaço declarado exige procedência em cada faixa.

        Sem isto, uma faixa que o *dado* sugeriu (SPF de terceiro, ASN relacionado)
        entraria como alvo sem ninguém ter autorizado — foi o que quase aconteceu.
        """
        falta = self.unauthorized_cidrs()
        if falta:
            raise ScopeError(
                "varredura de espaço declarado exige `authorized_by` em cada faixa; "
                f"sem procedência: {', '.join(falta)}. No escopo, use "
                '{"range": "203.0.113.0/24", "authorized_by": "ROE 2026-001, item 3"}. '
                "Faixa derivada de SPF/ASN/PTR é inventário, não alvo."
            )

    def declared_blocks(
        self,
        *,
        block_prefix: int = 24,
        ipv6: bool = False,
        max_addresses: int = 65536,
    ) -> tuple[list[tuple[str, list[str]]], list[tuple[str, str]]]:
        """Divide o espaço autorizado em **blocos** (varredura incremental/retomável).

        Devolve `(blocos, ignorados)`: blocos como `(cidr, [endereços])`, e faixas não
        varridas com o motivo — nunca em silêncio (faixa grande demais é decisão
        explícita do operador, não omissão da ferramenta).
        """
        blocks: list[tuple[str, list[str]]] = []
        skipped: list[tuple[str, str]] = []
        for grant in self.grants:
            net = grant.network
            if not grant.authorized:
                skipped.append((grant.range, "sem procedência de autorização"))
                continue
            if net.version == 6 and not ipv6:
                skipped.append((grant.range, "IPv6 desabilitado (scan_ipv6=false)"))
                continue
            # 0 = SEM TETO (D49: teto de investigação é decisão explícita do operador).
            # A lista retornada contém todos os blocos e endereços; para redes grandes,
            # memória e tempo crescem com o espaço. O operador pode definir max_addresses.
            if int(max_addresses) > 0 and net.num_addresses > int(max_addresses):
                skipped.append(
                    (
                        grant.range,
                        f"{net.num_addresses} endereços excede o teto de "
                        f"{max_addresses} endereço(s) por faixa (nmap_sweep_max_addresses)",
                    )
                )
                continue
            prefix = max(int(block_prefix), net.prefixlen)
            for block in net.subnets(new_prefix=prefix):
                # CIDR aqui é uma FAIXA AUTORIZADA, não necessariamente uma sub-rede
                # operacional: um /24 pode ser recorte de um /16, com .0 e .255 válidos.
                # Assim, nem a faixa nem suas divisões artificiais descartam extremos.
                addrs = [str(a) for a in block if self.ip_in_scope(str(a))]
                if addrs:
                    blocks.append((str(block), addrs))
        return blocks, skipped

    # ------------------------------------------------------------------ apresentação

    def describe(self) -> str:
        auth = self.authorization_ref or "SEM AUTORIZAÇÃO DECLARADA"
        return (
            f"escopo '{self.name}' | autorização: {auth} | tier_max={self.tier_max} | "
            f"{len(self.domains)} domínio(s), {len(self.cidrs)} CIDR(s)"
        )


def example_scope() -> dict:
    return {
        "_comment": (
            "Escopo de teste. Preencha authorization_ref com a ROE/autorização formal. "
            "tier_max: 0=passivo, 1=leve (DNS/HTTP), 2=ativo (portscan/vuln), 3=intrusivo."
        ),
        "name": "exemplo",
        "authorization_ref": "",
        "tier_max": 1,
        "domains": ["example.com"],
        "cidrs": [],
        "exclude_cidrs": [],
        "exclude_hosts": ["dev-interno.example.com"],
        "allow_derived_ips": False,
        "notes": "Tool de laboratório. NÃO use em ativos de terceiros.",
    }
