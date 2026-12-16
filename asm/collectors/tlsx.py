"""Coletor: tlsx (dados de TLS/certificado — tier 1).

Dois valores concretos, além do inventário de TLS:

1. **Dados de certificado** por serviço HTTPS: emissor, subject, validade, serial,
   fingerprint, versão de TLS, cipher, JARM, wildcard. `self-signed` é derivado
   (emissor == subject). Expiração é **derivada no relatório** a partir de
   `tls_not_after` (fato estável) — guardar "dias para expirar" viraria ruído no diff.

2. **Descoberta por SAN**: nomes presentes no certificado sem medição de DNS **nesta
   rodada**. Nomes **no escopo** viram entidades `host:*` com `source = tlsx:san`; a
   fase de fechamento do pipeline (D85) resolve esses pendentes na MESMA rodada.
   Nomes fora do escopo ficam só como evidência (`tls_san`), para decisão humana —
   nunca viram ativo.

Cuidado de campo: `tlsx` **não aceita** `-san`/`-cn` junto com outros probes, e os flags
de má-configuração (`-ex`, `-ss`, `-wc`) são **filtros** (descartariam hosts saudáveis).
Por isso rodamos um único probe sem filtros e derivamos o resto.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_domain, canon_host, host_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext


class TlsxCollector(Collector):
    name = "tlsx"
    yield_expectation = "high"
    tool = "tlsx"
    tier = 1
    # Camada de ENDEREÇO, não o sucesso do httpx. Motivo (defeito real): enquanto o alvo
    # vinha do httpx, uma rodada em que o httpx devolveu 15 linhas fez o tlsx testar 15
    # hosts — certificado não depende de HTTP ter respondido. Também havia um "fallback"
    # tudo-ou-nada que só ligava se o httpx devolvesse ZERO: sucesso parcial desligava a
    # completude em silêncio.
    requires = ("dnsx",)
    description = "certificado TLS de todo host com A/AAAA: emissor, validade, SANs, versão/cipher"

    def __init__(
        self, name: str | None = None, only_targets: Sequence[str] | None = None
    ) -> None:
        """`name`/`only_targets` permitem a passada da fase de fechamento (D85):
        characterizar só os hosts recém-resolvidos, sem re-sondar os já medidos."""
        if name:
            self.name = name
        self._only_targets = {t for t in (only_targets or []) if t} or None

    # default de classe (ver httpx.py): instância sem `__init__` ainda encontra o atributo
    _only_targets: set[str] | None = None

    def targets(self, ctx: CollectorContext) -> list[str]:
        """Todo host com **A ou AAAA** nas portas de TLS — mais as portas HTTPS já vistas."""
        ports = [p.strip() for p in str(ctx.cfg.tls_ports or "443").split(",") if p.strip()]
        out = {
            f"{label}:{port}"
            for label in ctx.store.addressed_hosts(ctx.run_id, scope=ctx.scope)
            for port in ports
        }
        # Soma (não substitui): porta HTTPS vista pelo httpx que esteja fora da lista.
        rows = ctx.store.conn.execute(
            "SELECT DISTINCT e.label AS label, o2.value AS port FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "JOIN run_observations o2 ON o2.run_id = o.run_id "
            "  AND o2.entity_key = o.entity_key AND o2.attribute = 'http_port' "
            "WHERE o.run_id = ? AND o.attribute = 'http_scheme' AND o.value = 'https' "
            "AND e.exclusion_reason IS NULL",
            (ctx.run_id,),
        )
        for row in rows:
            if row["label"] and row["port"]:
                out.add(f"{row['label']}:{row['port']}")
        if self._only_targets is not None:
            # filtra pela parte HOST do alvo (`label:porta`); o rsplit preserva IPv6
            out = {t for t in out if t.rsplit(":", 1)[0] in self._only_targets}
        return sorted(out)

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        argv = [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-tv",        # versão de TLS
            "-cipher",
            "-hash",
            "sha256",
            "-jarm",
            "-se",        # serial
            "-tps",       # status do probe
            "-c",
            str(cfg.tls_threads),
            "-timeout",
            str(cfg.tls_timeout_s),
            "-retry",
            str(cfg.tls_retry),
        ]
        if cfg.tls_grab_certs:
            argv.append("-cert")
        resolvers, _src = cfg.effective_resolvers()
        if resolvers:
            argv += ["-r", ",".join(resolvers)]
        return argv

    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, int(ctx.cfg.tls_step_timeout_s))

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        seen_hosts: set[str] = set()
        for obj in result.json_lines():
            host = canon_host(obj.get("host") or "")
            if not host:
                continue
            key = host_key(host)
            seen_hosts.add(host)
            port = str(obj.get("port") or "443")
            yield (key, "host", host, "tls_port", port)

            if not obj.get("probe_status"):
                yield (key, "host", host, "flag", "tls_falhou")
                continue

            for field, attribute in (
                ("tls_version", "tls_version"),
                ("cipher", "tls_cipher"),
                ("key_exchange", "tls_key_exchange"),
                ("issuer_cn", "tls_issuer_cn"),
                ("issuer_dn", "tls_issuer_dn"),
                ("subject_cn", "tls_subject_cn"),
                ("subject_dn", "tls_subject_dn"),
                ("not_before", "tls_not_before"),
                ("not_after", "tls_not_after"),
                ("serial", "tls_serial"),
                ("jarm_hash", "jarm_hash"),
                ("sni", "tls_sni"),
            ):
                value = obj.get(field)
                if value:
                    yield (key, "host", host, attribute, str(value))

            for org in obj.get("issuer_org") or []:
                if org:
                    yield (key, "host", host, "tls_issuer_org", str(org))

            fingerprint = (obj.get("fingerprint_hash") or {}).get("sha256")
            if fingerprint:
                yield (key, "host", host, "tls_sha256", fingerprint)

            if obj.get("wildcard_certificate"):
                yield (key, "host", host, "tls_wildcard", "1")

            issuer = str(obj.get("issuer_dn") or obj.get("issuer_cn") or "")
            subject = str(obj.get("subject_dn") or obj.get("subject_cn") or "")
            if issuer and issuer == subject:
                yield (key, "host", host, "flag", "tls_self_signed")

            # ---- descoberta por SAN
            for raw in obj.get("subject_an") or []:
                name = canon_domain(str(raw))
                if not name:
                    continue
                yield (key, "host", host, "tls_san", name)
                yield from self._san_candidate(ctx, name, host)

    def _san_candidate(
        self, ctx: CollectorContext, name: str, cert_host: str
    ) -> Iterator[Observation]:
        """Nome de SAN no escopo sem medição de DNS NESTA rodada vira candidato a ativo.

        O critério é POR RODADA (`dns_status` observado agora), não a existência global
        da entidade: um nome conhecido de rodada antiga — mas não medido nesta — ficava
        de fora e o ciclo de descoberta só fechava na rodada seguinte (a seleção por
        `entity_exists` era estado mutável, a mesma família do §6.21/invariante 14).
        Quem já resolveu nesta rodada (subfinder+dnsx) não é re marcado: a passada de
        fechamento (`discovery_pending`) filtraria mesmo assim, por ausência de
        `dns_status`.
        """
        if name == cert_host or name.endswith(".local") or "." not in name:
            return
        if not ctx.scope.domain_in_scope(name):
            return  # fora do escopo: fica só como evidência em `tls_san`
        if ctx.store.attribute_seen_in_run(ctx.run_id, host_key(name), "dns_status"):
            return
        root = ctx.scope.root_domain(name)
        yield (host_key(name), "host", name, "parent_domain", root)
        yield (host_key(name), "host", name, "source", "tlsx:san")
        yield (host_key(name), "host", name, "flag", "san_discovered")
