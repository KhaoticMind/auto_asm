"""Helpers compartilhados pelos testes (sem rede, sem dependências externas)."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

from asm.config import Config, KNOWN_TOOLS, DEFAULT_SUBFINDER_SOURCES
from asm.db import apply_migrations, connect
from asm.store import Store

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class Sandbox:
    """Diretório temporário com banco, config e ferramentas falsas instaladas."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="asm-test-")
        self.home = Path(self._tmp.name)
        self.fixture_dir = self.home / "fixture"
        self.fixture_dir.mkdir(parents=True, exist_ok=True)
        self.bin_dir = self.home / "bin"
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.fake_subfinder = self._install("fake_subfinder.py", "subfinder")
        self.fake_dnsx = self._install("fake_dnsx.py", "dnsx")
        self.fake_httpx = self._install("fake_httpx.py", "httpx")
        self.fake_tlsx = self._install("fake_tlsx.py", "tlsx")
        self.fake_katana = self._install("fake_katana.py", "katana")
        self.fake_nuclei = self._install("fake_nuclei.py", "nuclei")
        self.fake_nmap = self._install("fake_nmap.py", "nmap")
        self.fake_whatweb = self._install("fake_whatweb.py", "whatweb")
        self.fake_dig = self._install("fake_dig.py", "dig")
        self.fake_gau = self._install("fake_gau.py", "gau")
        self._conns: list = []

    def _install(self, source: str, target: str) -> Path:
        dest = self.bin_dir / target
        shutil.copy(FIXTURES / source, dest)
        dest.chmod(0o755)
        return dest

    def write_config(self, tools_override: dict[str, str] | None = None, **extra) -> Config:
        # NENHUMA ferramenta real pode ser alcançada nos testes: as que têm fake usam o
        # fake; as demais apontam para caminho inexistente (teste nunca sai para a rede).
        # `tools_override` existe para o teste que precisa SIMULAR ferramenta ausente
        # (`/nonexistent/x`) sem perder os fakes das outras (passar `tools=` no `extra`
        # substituiria o dicionário inteiro e apontaria tudo para o vazio).
        tools = {name: f"/nonexistent/{name}" for name in KNOWN_TOOLS}
        tools.update(
            {
                "subfinder": str(self.fake_subfinder),
                "dnsx": str(self.fake_dnsx),
                "httpx": str(self.fake_httpx),
                "tlsx": str(self.fake_tlsx),
                "katana": str(self.fake_katana),
                "nuclei": str(self.fake_nuclei),
                "nmap": str(self.fake_nmap),
                "whatweb": str(self.fake_whatweb),
                "dig": str(self.fake_dig),
                "gau": str(self.fake_gau),
            }
        )
        if tools_override:
            tools.update(tools_override)
        payload = {
            "tools": tools,
            "env": {"ASM_FAKE_DIR": str(self.fixture_dir)},
            "tool_timeout_s": 60,
            "wildcard_labels": 5,
            "wildcard_threshold": 4,
            "wildcard_keep_sourced": False,
            "dns_control_names": [],   # nos testes o controle é o próprio apex
            "dnsx_resolvers": "127.0.0.1",  # evita cair em resolvers públicos nos testes
            "dns_verify": False,       # probe de RCODE é UDP real: teste não sai para a rede
            "subfinder_all": False,
            "subfinder_sources": list(DEFAULT_SUBFINDER_SOURCES),
            "endpoint_discovery_mode": "off",  # crawl é etapa pesada: opt-in no teste
            "endpoint_depth": 1,
            "nmap_sweep_ports": "core,moderno",
            "nmap_sweep_block_reuse_days": 7,
            "ptr_lookup_mode": "observed",
            "ptr_lookup_block_reuse_days": 7,
            "ptr_lookup_promote": False,
            "nuclei_reuse_days": 7,
            "published_groups": "",            # busca de arquivos declarados: opt-in
            "published_fetch_sitemaps": False,  # sitemap é HTTP stdlib real: fora do teste
            "whatweb_enabled": False,
            "ua_gate_tcp_probe": False,   # connect TCP é rede real: opt-in
            # ATENÇÃO: teste que configurar `port_scan_control` faz o gate de TCP ABRIR SOCKET
            # de verdade. Nesses casos, faça `mock.patch("asm.health.socket.create_connection")`
            # — ou o teste sai para a rede (D17). Sem controle, o gate só avisa que não
            # verificou (e a rodada segue).          # fingerprint é opt-in no teste (fake próprio)
            "dnsx_types": ["a", "aaaa", "cname", "ns", "mx", "txt", "soa", "caa"],
        }
        payload.update(extra)
        (self.home / "config.json").write_text(
            json.dumps(payload, indent=2), encoding="utf-8"
        )
        return Config.load(home=self.home)

    def scope(self, name: str = "exemplo", **extra):
        from asm.scope import Scope

        payload = {
            "name": name,
            "authorization_ref": "ROE-TESTE-001",
            "tier_max": 1,
            "domains": ["example.com"],
            "cidrs": [],
            "exclude_hosts": [],
        }
        payload.update(extra)
        path = self.home / f"scope-{name}.json"
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return Scope.from_file(path)

    def write_fixtures(
        self,
        subdomains: list[tuple[str, str]],
        dns: dict[str, dict],
        wildcard_ip: str | None = "198.51.100.7",
    ) -> None:
        lines = [
            json.dumps({"host": host, "input": "example.com", "source": source})
            for host, source in subdomains
        ]
        (self.fixture_dir / "subfinder.jsonl").write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )
        dns_lines = [f"{host}\t{json.dumps(rec)}" for host, rec in dns.items()]
        (self.fixture_dir / "dnsx.tsv").write_text(
            "\n".join(dns_lines) + "\n", encoding="utf-8"
        )
        wild = f".example.com\t{json.dumps({'ip': wildcard_ip})}\n" if wildcard_ip else ""
        (self.fixture_dir / "wildcard.tsv").write_text(wild, encoding="utf-8")

    def write_web_fixtures(self, web: dict[str, dict], tls: dict[str, dict]) -> None:
        """Fixtures de HTTP (chave=host) e TLS (chave=`host:porta`)."""
        (self.fixture_dir / "web.tsv").write_text(
            "\n".join(f"{h}\t{json.dumps(rec)}" for h, rec in web.items()) + "\n",
            encoding="utf-8",
        )
        (self.fixture_dir / "tls.tsv").write_text(
            "\n".join(f"{t}\t{json.dumps(rec)}" for t, rec in tls.items()) + "\n",
            encoding="utf-8",
        )

    def write_endpoint_fixtures(
        self, entries: list[dict], filter_by_seed: bool = True
    ) -> None:
        """Entradas no formato do katana: `{"request": {"endpoint": URL}, "response": {...}}`.

        `filter_by_seed=False` faz o fake devolver tudo — é assim que se testa o filtro de
        ESCOPO do coletor (link cross-domain que o crawl pode reportar).
        """
        (self.fixture_dir / "endpoints.jsonl").write_text(
            "\n".join(json.dumps(item) for item in entries) + "\n", encoding="utf-8"
        )
        marcador = self.fixture_dir / "endpoints.all"
        if filter_by_seed:
            marcador.unlink(missing_ok=True)
        else:
            marcador.write_text("1\n", encoding="utf-8")

    def write_gau_fixtures(self, urls: list[str]) -> None:
        """Fixtures do `gau` falso: URLs históricas (formato `{"url": ...}` por linha)."""
        (self.fixture_dir / "gau.jsonl").write_text(
            "\n".join(json.dumps({"url": u}) for u in urls) + "\n", encoding="utf-8"
        )

    def write_dig_fixtures(self, mapa: dict[str, str]) -> None:
        """Fixtures do `dig` falso: `{"<nome> <TIPO>": "<stdout>"}` (ou `"prova:<zona>"`)."""
        (self.fixture_dir / "dig.json").write_text(
            json.dumps(mapa, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    def write_nuclei_fixtures(self, findings: list[dict]) -> None:
        """Achados no formato do nuclei: `{"template-id": ..., "info": {...}, "matched-at": URL}`."""
        (self.fixture_dir / "nuclei.jsonl").write_text(
            "\n".join(json.dumps(item) for item in findings) + "\n", encoding="utf-8"
        )

    def write_service_fixtures(
        self,
        ports: dict[str, list[tuple[int, str]]],
        services: dict[tuple[str, str], dict[str, str]],
    ) -> None:
        """`ports` = ip -> [(porta, proto)]; `services` = (ip, porta) -> nome/produto/versão."""
        port_lines = [
            f"{ip}\t{port}\t{proto}" for ip, items in ports.items() for port, proto in items
        ]
        (self.fixture_dir / "ports.tsv").write_text(
            "\n".join(port_lines) + "\n", encoding="utf-8"
        )
        svc_lines = [
            "\t".join([ip, port, info.get("name", ""), info.get("product", ""), info.get("version", "")])
            for (ip, port), info in services.items()
        ]
        (self.fixture_dir / "services.tsv").write_text(
            "\n".join(svc_lines) + "\n", encoding="utf-8"
        )
        # visão para a VARREDURA por bloco (`nmap_sweep` lê `sweep.tsv`): a mesma porta aberta,
        # com estado e motivo — é o vocabulário que o nmap real entrega com `--reason`.
        sweep_lines = [
            "\t".join(
                [ip, str(port), "open", "syn-ack", services.get((ip, str(port)), {}).get("name", "")]
            )
            for ip, items in ports.items()
            for port, _proto in items
        ]
        (self.fixture_dir / "sweep.tsv").write_text(
            "\n".join(sweep_lines) + ("\n" if sweep_lines else ""), encoding="utf-8"
        )

    def open_db(self) -> tuple:
        conn = connect(self.home / "data" / "asm.sqlite3")
        apply_migrations(conn)
        self._conns.append(conn)
        return conn, Store(conn, max_value_len=4096)

    def cleanup(self) -> None:
        for conn in self._conns:
            try:
                conn.close()
            except Exception:  # pragma: no cover
                pass
        self._tmp.cleanup()

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, *exc) -> None:
        self.cleanup()


def run_fixtures_v1() -> tuple[list[tuple[str, str]], dict[str, dict]]:
    subs = [
        ("www.example.com", "crtsh"),
        ("api.example.com", "crtsh"),
        ("mail.example.com", "dnsdumpster"),
        ("junk.example.com", "crtsh"),
        ("evil.other.com", "crtsh"),
    ]
    dns = {
        "example.com": {
            "a": ["52.10.20.30"],
            "ns": ["ns1.example.com", "ns2.example.com"],
            "txt": ["v=spf1 include:_spf.example.com -all"],
            "soa": ["ns1.example.com"],
        },
        "www.example.com": {
            "a": ["52.10.20.31"],
            "cname": ["alb-external-123.sa-east-1.elb.amazonaws.com"],
        },
        "api.example.com": {"a": ["52.10.20.32"]},
        "mail.example.com": {"a": ["52.10.20.33"], "mx": ["10 mail.example.com"]},
        "junk.example.com": {"a": ["198.51.100.7"]},
    }
    return subs, dns


def run_fixtures_v2() -> tuple[list[tuple[str, str]], dict[str, dict]]:
    subs = [
        ("api.example.com", "crtsh"),
        ("mail.example.com", "dnsdumpster"),
        ("intranet.example.com", "crtsh"),
        ("junk.example.com", "crtsh"),
        ("novo.example.com", "crtsh"),
        ("evil.other.com", "crtsh"),
    ]
    dns = {
        "example.com": {
            "a": ["52.10.20.30"],
            # troca de provedor de DNS: ns1/ns2 saem, ns3 entra (mudança multivalorada)
            "ns": ["ns3.example.com"],
            "txt": ["v=spf1 include:_spf.example.com -all"],
            "soa": ["ns3.example.com"],
        },
        "api.example.com": {"a": ["52.10.20.99"]},   # IP mudou
        "mail.example.com": {"a": ["52.10.20.33"], "mx": ["10 mail.example.com"]},
        "intranet.example.com": {
            "a": ["10.1.2.3"],
            "has_internal_ips": True,
            "internal_ips": ["10.1.2.3"],
        },   # endereçamento interno em DNS público
        "novo.example.com": {"a": ["52.10.20.40"]},  # ativo novo
        "junk.example.com": {"a": ["198.51.100.7"]},
    }
    return subs, dns
