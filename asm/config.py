"""Configuração da ferramenta (arquivo `config.json` no diretório de trabalho)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from .providers import find_asn_db

logger = logging.getLogger("asm")

DEFAULT_DNSX_TYPES = ["a", "aaaa", "cname", "ns", "mx", "txt", "soa", "caa"]
# Fontes do subfinder que o projeto usa por default — política explícita, não default do
# binário. Fonte que exige chave de API segue listada, mas só produz com chave no
# provider-config (`subfinder_provider_config`); a rodada registra quais têm chave.
DEFAULT_SUBFINDER_SOURCES = (
    # Certificate Transparency (a espinha dorsal: ~95% dos nomes vieram daqui)
    "crtname",
    "crtsh",
    # passive DNS / agregadores gratuitos que responderam de fato
    "hackertarget",
    "digitorus",
    "anubis",
    "shodanct",
    "scanmalware",
    "subdomaincenter",
    # histórico e passive DNS: onde o log de certificado é CEGO (host HTTP puro, sem cert)
    "waybackarchive",
    "commoncrawl",
    "rapiddns",
)

KNOWN_TOOLS = (
    "subfinder",
    "dnsx",
    "httpx",
    "tlsx",
    "nmap",
    "nuclei",
    "katana",
    "whatweb",
    "asnmap",
    "gowitness",
    "masscan",
    "amass",
    "gau",
    "waybackurls",
    "dig",
)


def system_resolvers(path: str = "/etc/resolv.conf") -> list[str]:
    """Resolvers do sistema operacional (fallback quando nada é configurado).

    Em rede corporativa, UDP/53 para 1.1.1.1/8.8.8.8 normalmente é bloqueado no
    egress: usar o resolver da casa é o caminho que funciona — e evita vazar consulta
    para fora do ambiente.
    """
    out: list[str] = []
    try:
        for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                addr = parts[1].strip()
                if addr and addr not in ("0.0.0.0", "::"):
                    out.append(addr)
    except OSError:
        return []
    return out


def _with_port(addr: str) -> str:
    """`10.0.0.1` -> `10.0.0.1:53`; `::1` -> `[::1]:53`; preserva `ip:porta`."""
    addr = addr.strip()
    if addr.startswith("["):
        return addr if "]:" in addr else addr + ":53"
    if addr.count(":") == 1:
        return addr
    if ":" in addr:
        return f"[{addr}]:53"
    return f"{addr}:53"


def system_resolvers_with_port(path: str = "/etc/resolv.conf") -> list[str]:
    return [_with_port(r) for r in system_resolvers(path)]


class ConfigError(Exception):
    """Erro de configuração — falha cedo, com mensagem útil."""


def _campos_lista(cls) -> frozenset[str]:
    """Nomes dos campos de configuração que são lista (descobertos pelo default)."""
    nomes: set[str] = set()
    for campo in fields(cls):
        if campo.default_factory is None:      # type: ignore[comparison-overlap]
            continue
        try:
            padrao = campo.default_factory()   # type: ignore[misc]
        except TypeError:
            continue
        if isinstance(padrao, list):
            nomes.add(campo.name)
    return frozenset(nomes)


@dataclass
class Config:
    """Configuração efetiva de uma execução."""

    home: Path = field(default_factory=lambda: Path(os.environ.get("ASM_HOME", ".")))
    data_dir: Path | None = None
    reports_dir: Path | None = None
    db_path: Path | None = None

    # caminhos explícitos de ferramentas (ausente => busca no PATH via shutil.which)
    tools: dict[str, str] = field(default_factory=dict)
    # variáveis de ambiente extras passadas a todo subprocesso
    env: dict[str, str] = field(default_factory=dict)

    tool_timeout_s: int = 43200   # 12 h (backstop de etapa; configurável)
    # heartbeat de passo longo: mostra linhas recebidas em intervalo fixo (0 = silencioso)
    progress_interval_s: int = 30
    # Watchdog de progresso por etapa: sem SAÍDA NOVA por este tempo a etapa está pendurada
    # (não medindo) e é interrompida com o parcial preservado. 0 = desligado. O prazo
    # absoluto não basta: ferramenta travada em connect não respeita o próprio timeout — o
    # whatweb prendeu 4 threads em SYN-SENT e ficou >1 h sem produzir linha.
    step_idle_timeout_s: int = 1800
    # Perfil de velocidade (`normal`|`gentle`|`aggressive`|`long`, ver asm/speed.py):
    # pacote de política aplicado como BASE, antes do config do operador. Vai gravado na
    # rodada e entra na identidade da medição (audit só compara perfil igual).
    speed_profile: str = "normal"
    # Persistência INCREMENTAL: a cada N linhas o parcial vira fato (não fica só em
    # memória até o fim). Etapa morta no meio deixa o que já coletou.
    observe_batch_lines: int = 200
    version_timeout_s: int = 20

    # subfinder (tier 0)
    subfinder_all: bool = True
    # provider-config do subfinder (chaves de API dos provedores). Vazio = default do
    # subfinder (`~/.config/subfinder/provider-config.yaml`). A chave NUNCA passa por argv:
    # argv é evidência gravada (`tool_runs.argv_json`) — credencial em evidência é vazamento.
    subfinder_provider_config: str = ""
    # `-all` solicita todas as fontes da versão instalada. Algumas precisam de chave;
    # o conjunto curado anterior permanece disponível em DEFAULT_SUBFINDER_SOURCES.
    subfinder_sources: list[str] = field(default_factory=list)
    # fontes a EXCLUIR: some passive sources injetam nomes placeholder em massa
    # (ex.: 'anubis' devolveu 22k nomes de documentacao em example.com)
    subfinder_exclude_sources: list[str] = field(default_factory=list)
    subfinder_threads: int = 20
    subfinder_timeout_s: int = 30

    # --- resolvers DNS ---
    # Em rede corporativa isolada, o dnsx sem -r cai em resolvers públicos
    # (8.8.8.8/1.1.1.1) e vaza consulta. Se não houver resolver configurado
    # nem /etc/resolv.conf válido, abortar a rodada a menos que explicitamente
    # autorizado (--allow-public-resolvers).
    allow_public_dns_resolvers: bool = False

    # dnsx (tier 1)
    dnsx_types: list[str] = field(default_factory=lambda: list(DEFAULT_DNSX_TYPES))
    dnsx_threads: int = 100
    dnsx_rate_limit: int = 0  # 0 = sem -rl explícito
    dnsx_resolvers: str = ""
    dnsx_asn: bool = False
    dnsx_cdn: bool = True  # base de CDN embutida no binário: offline e barato
    dnsx_timeout_s: int = 5    # 3s/1 retry media 51% de no_answer contra resolver de ISP sob carga
    dnsx_retry: int = 2
    # --- caminho de CONTROLE por host: separa "respondeu 200" de "existe" (soft-404) ---
    baseline_enabled: bool = True
    # --- caminhos BÁSICOS/CONHECIDOS, curados e versionados (`known@v1`) ---
    known_paths_enabled: bool = True
    # --- confirmação de caminho por assinatura de conteúdo (`knownsig@v1`) ---
    known_verify_max: int = 0            # 0 = SEM TETO (D49)
    known_verify_threads: int = 10
    known_verify_rate_limit: int = 20
    known_verify_timeout_s: int = 12
    known_verify_retries: int = 2
    known_verify_step_timeout_s: int = 43200
    known_groups: str = "exposicao,diagnostico,admin,api,estado"
    baseline_path: str = "/.asm-baseline-7f3a9c-nao-existe"   # registrado na rodada
    # Verificação de RCODE dos nomes sem resposta: sem ela, "não existe" (NXDOMAIN) e
    # "não medido" (resolver calado) viram o mesmo rótulo. Custa 1 UDP por nome.
    dns_verify: bool = True
    dns_verify_max: int = 0   # 0 = SEM TETO
    dns_verify_threads: int = 20
    dns_verify_timeout_s: int = 4
    # Rótulo do VANTAGE desta coleta (de onde os pacotes saem). Registrar importa: a
    # visão de atacante depende do ponto de observação (DNS/GeoDNS, allowlist de WAF,
    # proxy). Comparar rodadas de vantages diferentes mistura mudança de ambiente com
    # mudança de observador. Ex.: "vps-sa-east-1", "residencial-algar", "lab-vm".
    vantage_label: str = ""

    # nomes usados SÓ para checar a saúde do caminho de DNS (não são escaneados)
    dns_control_names: list[str] = field(
        default_factory=lambda: ["one.one.one.one", "dns.google"]
    )

    # classificação de provedor/ASN (offline, ver asm/providers.py)
    provider_ranges_dir: str = ""  # vazio => <data_dir>/provider_ranges
    asn_db: str = ""               # vazio => <provider_ranges_dir>/asn.tsv[.gz]
    range_fetch_timeout_s: int = 180

    # httpx (tier 1) — fatos de HTTP
    http_threads: int = 50
    http_rate_limit: int = 100
    http_timeout_s: int = 12
    http_retries: int = 2      # medido: com 1 retry a mesma lista rendeu 24%; com 3, 31%
    http_probe_ports: str = ""      # ex.: "80,443,8080,8443"; vazio = padrão do httpx
    http_follow_redirects: bool = False
    http_tls_grab: bool = False     # TLS é responsabilidade do tlsx (evita dado duplicado)
    http_user_agent: str = ""       # vazio = auto-asm/<versão> (ASM interno autorizado)
    # headers de resposta: é o que revela a APLICAÇÃO atrás de WAF/F5 (cookies de
    # framework, X-Powered-By, x-amz-*, sprequestguid...). Nomes de cookie sim, valores não.
    http_include_headers: bool = True
    http_include_chain: bool = False
    # NÃO expomos `-csp-probe`/`-tls-probe`: eles fazem o httpx requisitar domínios de
    # TERCEIROS que aparecem em CSP/certificado (Google, Adobe, etc.). Seria varredura de
    # terceiro fora do escopo — o guardrail não cobre o que a ferramenta faz por dentro.

    # tlsx (tier 1) — fatos de TLS/certificado
    tls_threads: int = 40      # 15 threads com 874 alvos = etapa CORTADA em 900 s (medido)
    tls_step_timeout_s: int = 43200   # 12 h (backstop de etapa; configurável)  # orçamento da etapa inteira (não da conexão)
    tls_timeout_s: int = 15    # com 8s e 3 retries ainda havia falso 'falha de TLS'
    tls_retry: int = 5
    tls_grab_certs: bool = False    # -cert inclui PEM: infla o banco, off por padrão

    # CONNECT é limitado por threads/timeout: ~threads/(timeout_ms/1000) portas/s
    # Controle do gate de TCP: serviço COMPROVADAMENTE aberto e DENTRO do escopo
    # (ex.: ["203.0.113.28:443"]). Sem isso, a rodada não consegue provar que o caminho
    # de TCP funciona e uma varredura "tudo filtrado" seria falso negativo do meu lado.
    # Gate de TCP por SOCKET (stdlib): prova o caminho antes de varrer porta. Não usa
    # ferramenta de propósito — gate tem de ser controle INDEPENDENTE do que ele valida
    # (o gate via naabu lia o DNS da rodada e abortava toda varredura; D70).
    tcp_gate_enabled: bool = True
    tcp_gate_timeout_s: int = 5
    port_scan_control: list[str] = field(default_factory=list)
    scan_ipv6: bool = False         # varredura de porta só em IPv4 por padrão

    # --- cobertura da varredura de porta: o que é alvo, além do IP que tem nome ---
    # observed        = só IP observado no DNS desta rodada (econômico)
    # declared        = só o espaço declarado no escopo (completo, sem nome)
    # observed+declared = os dois (recomendado: ativo só-IP é invisível a pipeline
    #                     orientado a nome — VIP, interface de gerência)
    # Portas da varredura de DESCOBERTA (espaço declarado). Lista curta de propósito:
    # o objetivo é achar endereço vivo, não inventariar serviço. O inventário profundo
    # é a varredura por bloco no IP que tem nome.
    # 0 = SEM TETO. Aqui é guarda de EXPANSÃO (a faixa declarada vira lista de endereços), não
    # de investigação: sem teto, um /8 produz 16M de alvos (memória/tempo). O projeto usa /16
    # hoje; se um dia entrar faixa maior, o caminho é varrer bloco a bloco.
                                        # e o motivo é registrado (nunca em silêncio)

    # tlsx: portas de TLS testadas por host com endereço (A/AAAA)
    tls_ports: str = "443"

    # --- fechamento do ciclo de descoberta na MESMA rodada (D85) ---
    # Nomes descobertos DEPOIS do dnsx (SAN de certificado, caminhada NSEC, promoção de
    # PTR, host alcançado pelo crawl) ficam sem resolução até a rodada seguinte, porque a
    # fila de execução é linear. A fase de fechamento roda um laço limitado de
    # {dnsx nos pendentes -> httpx+tlsx nos recém-endereçados}; certificado lido na
    # caracterização pode revelar SAN novo -> itera. O excedente é contado
    # (`discovery_close_pendentes`), nunca sumido. 0 = desligado (registrado na rodada).
    discovery_close_rounds: int = 2

    # --- enumeração de CAMINHO (endpoint): o que a própria aplicação publica ---
    # published = arquivos conhecidos (robots/sitemap) + crawl raso
    # crawl     = o mesmo + endpoints extraídos de JavaScript, XHR e formulários
    # off       = desligado (registrado na rodada, nunca silencioso)
    endpoint_discovery_mode: str = "crawl"
    # Profundidade zero elimina o teto prático, mantendo o prazo da etapa. O Katana
    # não recebe zero diretamente, porque nessa ferramenta zero não executa o crawl.
    endpoint_depth: int = 0          # 0 = sem teto prático; prazo continua vigente
    endpoint_max_hosts: int = 0   # 0 = SEM TETO (toda semente em escopo é medida)
    endpoint_rate_limit: int = 15      # taxa GLOBAL (req/s)
    endpoint_host_rate_limit: int = 1  # taxa POR HOST (req/s) — é esta que evita nos bloquearmos
    endpoint_retry: int = 2            # explícito: antes era o default implícito da ferramenta
    endpoint_strategy: str = "breadth-first"  # breadth-first corta raso e uniforme se truncar
    endpoint_concurrency: int = 5
    endpoint_request_timeout_s: int = 10
    endpoint_step_timeout_s: int = 43200   # 12 h (backstop de etapa; configurável)
    # Fila do crawl (D86): `fair` = uma invocação por aplicação (semente host:porta) com o
    # orçamento da etapa repartido igualmente entre as apps pendentes (o que uma não usa
    # volta pro pool; apps não iniciadas por orçamento são CONTADAS, retomáveis).
    # `sequential` = comportamento antigo: UMA invocação com todas as sementes (o
    # escalonador do katana decide a ordem — um host com muitos links pode dominar).
    # O total da etapa NÃO muda em nenhum modo: é divisão do que já existe, não teto novo.
    # Valores em inglês (projeto público): antes eram `justa`/`sequencial`.
    endpoint_queue_mode: str = "fair"
    # --- superfície DECLARADA pelo dono (robots/sitemap/security.txt/openid/agents) ---
    published_groups: str = "core,extended,emerging"
    published_threads: int = 10
    published_rate_limit: int = 30
    published_timeout_s: int = 12
    published_retries: int = 2
    published_step_timeout_s: int = 43200   # 12 h (backstop de etapa; configurável)
    # --- whatweb: fingerprint de tecnologia (1 requisição/alvo, ~1849 assinaturas) ---
    # --- gate de IDENTIDADE (User-Agent): a recusa é do cliente ou do alvo? ---
    # Medido: o mesmo host responde 403 ao UA do WhatWeb e 200 a um UA de navegador. A
    # identidade de navegador existe SÓ neste passo, declarada aqui e gravada na rodada.
    ua_gate_enabled: bool = True
    # fase 1: liveness TCP com prazo que o KERNEL respeita (o mesmo connect da medição
    # HTTP; o `-timeout` do httpx/whatweb não limita a fase de connect)
    ua_gate_tcp_probe: bool = True
    ua_gate_connect_timeout_s: int = 3
    ua_gate_probe_threads: int = 50
    ua_gate_user_agent: str = ""     # vazio = UA de navegador embutida (ver ua_gate.py)
    ua_gate_max: int = 0             # 0 = SEM TETO (D49)
    ua_gate_threads: int = 6
    ua_gate_rate_limit: int = 10
    ua_gate_timeout_s: int = 12
    ua_gate_retries: int = 2
    ua_gate_step_timeout_s: int = 43200
    whatweb_enabled: bool = True
    whatweb_aggression: int = 1   # 1 = 1 requisição/alvo. 3/4 fazem requisições extra
    whatweb_threads: int = 10
    whatweb_open_timeout_s: int = 15
    whatweb_read_timeout_s: int = 30
    whatweb_max: int = 0          # 0 = SEM TETO (D49)
    whatweb_step_timeout_s: int = 43200   # 12 h (backstop de etapa)
    published_max_bytes: int = 0           # 0 = sem teto; sitemaps lidos em fluxo
    published_fetch_sitemaps: bool = True  # busca sitemaps declarados (gzip/índice), limitado abaixo
    published_max_sitemap_fetches: int = 0   # 0 = SEM TETO
    # Caracterização do caminho (httpx por URL): orçamento PRÓPRIO, mais conservador que o
    # do httpx de host — são muitas requisições em caminhos que podem não existir.
    endpoint_http_max: int = 0   # 0 = SEM TETO (todo endpoint em escopo é caracterizado)
    endpoint_http_rate_limit: int = 20
    endpoint_http_threads: int = 10
    endpoint_http_timeout_s: int = 12
    endpoint_http_retries: int = 2
    endpoint_http_step_timeout_s: int = 43200   # 12 h (backstop de etapa; configurável)
    # resposta curta de bloqueio abaixo deste tamanho é tratada como página de borda
    endpoint_edge_max_bytes: int = 4096

    # --- nuclei: confirmação de tecnologia/versão e exposição (tier 2) ---
    # tech = templates de tecnologia (info/low): confirma produto e versão
    # findings = exposição/misconfiguração/TLS/takeover em severidade alta
    # off = desligado (registrado na rodada)
    # `product`: o nuclei CONFIRMA só o que os fingerprints já detectaram (workflow do
    # produto). Descoberta de tecnologia é trabalho de motor de fingerprint (httpx/whatweb):
    # medido, `-tags tech` são 1216 templates e ≥800 requisições contra UM endpoint.
    # Valores em inglês (projeto público): `produto` virou `product`.
    nuclei_mode: str = "product"
    nuclei_templates_dir: str = ""   # vazio = ~/nuclei-templates
    nuclei_findings_tags: str = "exposure,misconfig,ssl,takeover"
    # inclui info/low de propósito: neste parque o que os templates acham de concreto é
    # divulgação de versão e cookie sem `Secure`/`HttpOnly` — filtrar só high+ devolve
    # "0 achados" que parece ambiente limpo, quando é só política estreita.
    nuclei_findings_severity: str = "critical,high,medium,low,info"
    # LOTE de endpoints por rodada. 760 templates de tecnologia × centenas de endpoints é
    # ordem de centenas de milhares de requisições: nenhum WAF perdoa. Retoma na próxima.
    nuclei_max_targets: int = 0   # 0 = SEM TETO (todo candidato é testado)
    nuclei_reuse_days: int = 0
    nuclei_rate_limit: int = 30
    nuclei_concurrency: int = 10
    nuclei_timeout_s: int = 10
    nuclei_retries: int = 1
    nuclei_step_timeout_s: int = 43200   # 12 h (backstop de etapa; configurável)

    # --- auditoria da MEDIÇÃO (`asm audit`): o que a rodada conseguiu medir ---
    audit_window: int = 10              # rodadas de histórico do mesmo escopo
    audit_collapse_factor: float = 0.35  # ratio < fator × maior já visto = colapsada
    audit_suspect_factor: float = 0.7
    audit_min_inputs: int = 20          # abaixo disso não se julga aproveitamento
    audit_input_tolerance: float = 0.5  # histórico só serve de régua se a ENTRADA for
                                        # da mesma ordem (senão rodada --only vira alarme)
    audit_hard_floor: float = 0.05      # sem histórico, abaixo disso é colapso
    audit_max_inconclusive: float = 0.25  # no_answer/SERVFAIL acima disso = suspeita

    # nmap (tier 2) — serviço/versão dos serviços encontrados
    # T = CONNECT (completa o handshake) | S = SYN (raw socket, exige root)
    # Em WSL2 com rede espelhada / atrás de NAT o SYN **não retorna**: o alvo aparece
    # como "filtered" mesmo estando aberto. Medido: varredura rasa em 80/443 achava o
    # nmap (SYN, root) reportava filtered para os mesmos IPs. Só mude para "S" se você
    # tiver provado, com controle, que SYN/ACK volta na sua rede.
    # --- varredura de portas por BLOCO do espaço declarado (`nmap_sweep`) ---
    # Timing -T3 é DECISÃO DO OPERADOR: medimos que agressividade compra tempo com mentira
    # (o mesmo /27 deu 5, 8, 3 e 15 portas abertas conforme o paralelismo/retry).
    # --- DNS reverso (PTR) dos IPs observados: caminho de NOME para ativo só-IP ---
    # O nmap roda com `-n` (sem resolução) de propósito; o PTR é fato nosso, com procedência e
    # taxa próprias. Só endereços no escopo; PTR é INVENTÁRIO, nunca alvo (D27).
    ptr_lookup_enabled: bool = True
    # `observed` = enriquecimento (reverso do que já conhecemos). `declared` = DESCOBERTA do
    # espaço autorizado (escala com o espaço, retomável por bloco, política explícita).
    ptr_lookup_mode: str = "declared"
    ptr_lookup_threads: int = 50
    ptr_lookup_rate_limit: int = 50     # taxa, não teto de descoberta
    ptr_lookup_observed_runs: int = 10  # janela de rodadas para "o que já conhecemos"
    ptr_lookup_verify: bool = True      # ida e volta: o nome aponta para quem o declarou?
    ptr_lookup_verify_max: int = 0      # 0 = sem teto (D49)
    # Promoção exige nome em domínio declarado e prova de ida e volta.
    ptr_lookup_promote: bool = True
    ptr_lookup_promote_max: int = 0
    ptr_lookup_block_prefix: int = 24   # modo declared: bloco = unidade de retomada
    ptr_lookup_block_reuse_days: int = 0
    ptr_lookup_max_blocks: int = 0      # 0 = sem teto
    ptr_lookup_max_addresses: int = 0   # 0 = sem teto (guarda de EXPANSÃO)
    ptr_lookup_step_timeout_s: int = 3600
    # --- AXFR (transferência de zona reversa): opt-in EXPLÍCITO ---
    # Requisição que pede à autoridade para despejar a zona; a resposta esperada é recusa,
    # e o pedido aparece do lado de quem responde. Nunca automático.
    ptr_axfr_enabled: bool = False
    ptr_axfr_zone: str = ""             # vazio = deriva a zona das faixas declaradas
    ptr_axfr_step_timeout_s: int = 600
    # --- DNSSEC: a zona é enumerável (NSEC walk)? ---
    # Não é exploração: é consulta DNS ao autoritativo. O que muda é a POLÍTICA de resposta
    # da zona (NSEC real permite andar; NSEC3 e black-lies não) — por isso o resultado é
    # achado de postura, não falha de medição.
    dnssec_walk_enabled: bool = True
    dnssec_walk_max_steps: int = 0       # 0 = sem teto de nomes
    dnssec_walk_timeout_s: int = 15      # prazo por consulta (curto: são consultas DNS)
    dnssec_walk_step_timeout_s: int = 3600  # protege contra corrente que nunca fecha
    # --- wayback (URLs históricas: Web Archive/Common Crawl) — PASSIVO (tier 0) ---
    # Roda ANTES do dnsx: nome descoberto aqui é resolvido na mesma rodada.
    wayback_enabled: bool = True
    wayback_providers: str = "wayback,commoncrawl,otx,urlscan"
    wayback_include_paths: bool = True   # caminhos entram marcados como `historico=sim`
    wayback_max_urls: int = 0            # 0 = sem teto (D49); excedente vai para `wayback_truncated`
    wayback_max_hosts: int = 0           # 0 = sem teto; excedente conta hosts únicos
    wayback_threads: int = 2
    wayback_timeout_s: int = 45          # por requisição ao arquivo de terceiro
    wayback_step_timeout_s: int = 3600
    # carry-over entre rodadas (memória de candidatos; medição sempre fresca)
    carryover_enabled: bool = True
    carryover_max_dead_days: int = 30    # janela em DIAS (não em rodadas)
    carryover_layers: str = "hosts,endpoints,ips,services"
    nmap_sweep_enabled: bool = True
    nmap_sweep_block_prefix: int = 27        # 32 IPs por bloco (unidade de retomada)
    # default do operador (r5, 2026-12-18; alinhado no versionado em 2026-12-22 —
    # §10.3/19): `core,moderno` = 241 portas do catálogo `ports@v1` (o próprio
    # design do catálogo diz "core é a lista da VARREDURA"). `full` (65.535)
    # continua disponível como escolha explícita; a janela de reuso por bloco é
    # por política (`current_policy`), então trocar de catálogo re-mede o que
    # importa em vez de fingir cobertura (D80).
    nmap_sweep_ports: str = "core,moderno"
    nmap_sweep_timing: str = "-T3"
    nmap_sweep_min_parallelism: int = 50
    nmap_sweep_max_retries: int = 3
    nmap_sweep_max_rate: int = 0             # 0 = sem teto global (a taxa por host importa)
    nmap_sweep_host_timeout_s: int = 300
    nmap_sweep_max_blocks: int = 0           # 0 = sem teto (D49); o excedente fica para a próxima
    # Rodadas recentes consultadas para a ORDEM (blocos com endereço já observado primeiro).
    # Rodada tier-2-only não tem observação própria: sem isto a ordem vira ordem de CIDR.
    nmap_sweep_observed_runs: int = 10
    nmap_sweep_block_reuse_days: int = 0     # reuso opcional; 0 mede novamente
    nmap_sweep_max_addresses: int = 0      # 0 = sem teto (guarda de EXPANSÃO, D49)
    # Revalidação PERIÓDICA do gate de TCP (0 = só no início). Um sweep full leva ~18 h; o
    # gate rodar uma vez só não protege contra o caminho cair no meio (medido em 2026-10-15:
    # ~2 h fora). Sem isto, as horas seguintes viram `filtered` — a mentira que o gate evita.
    nmap_sweep_gate_every_blocks: int = 25
    nmap_sweep_step_timeout_s: int = 43200
    nmap_scan_type: str = "T"
    nmap_service_detection: bool = True
    nmap_version_light: bool = True
    # `-T3` e `--max-retries 3`: medido que agressividade compra tempo COM MENTIRA (o mesmo
    # /27 deu 5, 8, 3 e 15 portas abertas conforme o ajuste; `--max-retries 1` transforma SYN
    # derrubado sob rajada em "filtered", que é falso negativo). Aqui o custo é baixo — é uma
    # porta por invocação, em host que já respondeu.
    nmap_timing: str = "-T3"
    nmap_max_retries: int = 3
    # Serviço achado e NÃO identificado volta para a fila por N dias (a varredura por bloco não
    # re-sonda o bloco dentro da janela de reuso, então sem isto ele ficaria sem tentativa)
    nmap_identify_reuse_days: int = 7
    nmap_max_services: int = 0      # 0 = sem teto
    nmap_timeout_s: int = 900
    nmap_host_timeout_s: int = 300

    # detecção de wildcard DNS
    wildcard_labels: int = 5
    wildcard_threshold: int = 4
    wildcard_keep_sourced: bool = True  # host com evidência independente sobrevive ao wildcard

    # higiene de dados
    max_value_len: int = 4096

    def __post_init__(self) -> None:
        # `--set chave=a,b` chega como STRING: sem coagir, `",".join(valor)` iteraria os
        # CARACTERES e o `-sources` do subfinder receberia "c,r,t,n,a,m,e". Bug latente, e
        # silencioso — o tipo certo só aparecia muito depois, no argv.
        for nome in _campos_lista(type(self)):
            valor = getattr(self, nome, None)
            if isinstance(valor, str):
                setattr(self, nome, [p.strip() for p in valor.split(",") if p.strip()])
        self.home = Path(self.home).expanduser().resolve()
        self.data_dir = Path(self.data_dir or self.home / "data").expanduser()
        self.reports_dir = Path(self.reports_dir or self.home / "reports").expanduser()
        self.db_path = Path(self.db_path or self.data_dir / "asm.sqlite3").expanduser()
        self.data_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ utilidades

    @property
    def runs_dir(self) -> Path:
        return self.data_dir / "runs"

    def ranges_dir(self) -> Path:
        """Diretório das faixas publicadas por provedor (ver `asm fetch-ranges`)."""
        if self.provider_ranges_dir:
            return Path(self.provider_ranges_dir)
        return self.data_dir / "provider_ranges"

    def asn_db_path(self) -> str:
        """Base de ASN explícita, ou o primeiro candidato no diretório de faixas."""
        if self.asn_db:
            return self.asn_db
        found = find_asn_db(self.ranges_dir())
        return str(found) if found else ""

    def run_dir(self, run_id: int) -> Path:
        d = self.runs_dir / f"run-{run_id:04d}"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def tool(self, name: str) -> str | None:
        """Caminho do executável: config explícita > PATH."""
        configured = self.tools.get(name)
        if configured:
            return configured
        return shutil.which(name)

    def require_tool(self, name: str) -> str:
        path = self.tool(name)
        if not path:
            raise ConfigError(
                f"ferramenta '{name}' não encontrada. Instale (ex.: `pdtm -i {name}`) "
                f"ou defina tools.{name} no config.json"
            )
        return path

    def effective_resolvers(self) -> tuple[list[str], str]:
        """Resolvers efetivos e a origem (para proveniência e relatório)."""
        raw = (self.dnsx_resolvers or "").strip()
        if raw:
            return [r.strip() for r in raw.split(",") if r.strip()], "config"
        sysr = system_resolvers_with_port()
        if sysr:
            return sysr, "sistema (/etc/resolv.conf)"
        if self.allow_public_dns_resolvers:
            return [], "padrão do dnsx (resolvers públicos)"
        return (
            [],
            "indisponível — nenhum resolver configurado "
            "(use --allow-public-resolvers para permitir resolvers públicos)",
        )

    def validate(self) -> "Config":
        """Valida combinações inválidas na carga (falhar cedo > descobrir no meio)."""
        if self.subfinder_all and self.subfinder_sources:
            raise ConfigError(
                "subfinder_all=true COM subfinder_sources preenchido: são duas políticas de "
                "cobertura diferentes (todas as fontes da VERSÃO instalada x lista explícita e "
                "reprodutível). Escolha uma: limpe a lista "
                "(`--set subfinder_all=true --set subfinder_sources=`) ou deixe -all desligado"
            )
        if str(self.ptr_lookup_mode or "").strip().lower() not in ("observed", "declared", "off"):
            raise ConfigError(
                f"ptr_lookup_mode inválido: {self.ptr_lookup_mode!r} "
                "(use observed | declared | off)"
            )
        if not 1 <= int(self.nmap_sweep_block_prefix) <= 128:
            raise ConfigError("nmap_sweep_block_prefix deve estar entre 1 e 128")
        if int(self.nmap_sweep_max_addresses) < 0:
            raise ConfigError("nmap_sweep_max_addresses não aceita negativo (0 = sem teto)")
        if int(self.nmap_sweep_block_reuse_days) < 0:
            raise ConfigError("nmap_sweep_block_reuse_days deve ser >= 0")
        if int(self.tcp_gate_timeout_s) < 1:
            raise ConfigError("tcp_gate_timeout_s deve ser >= 1")
        if int(self.carryover_max_dead_days) < 0:
            raise ConfigError("carryover_max_dead_days não aceita negativo")
        _layers = {t.strip() for t in str(self.carryover_layers).split(",") if t.strip()}
        _desconhecidas = _layers - {"hosts", "endpoints", "ips", "services"}
        if _desconhecidas:
            raise ConfigError(
                f"carryover_layers desconhecidos: {sorted(_desconhecidas)} "
                "(camadas: hosts, endpoints, ips, services)"
            )
        if not _layers:
            raise ConfigError("carryover_layers vazio (ex.: 'hosts,endpoints')")
        if int(self.dnssec_walk_step_timeout_s) < 1:
            raise ConfigError("dnssec_walk_step_timeout_s deve ser >= 1")
        if not 1 <= int(self.whatweb_aggression) <= 4:
            raise ConfigError(
                "whatweb_aggression deve estar entre 1 e 4 (1 = 1 requisição por alvo; "
                "3/4 fazem requisições adicionais)"
            )
        if str(self.endpoint_queue_mode or "").strip().lower() not in ("fair", "sequential"):
            raise ConfigError(
                f"endpoint_queue_mode inválido: {self.endpoint_queue_mode!r} "
                "(use fair | sequential — ver D86)"
            )
        if int(self.whatweb_max) < 0:
            raise ConfigError("whatweb_max não aceita negativo (0 = sem teto)")
        # 0 = sem teto é válido em todos os limites de investigação; negativo é erro
        for campo in (
            "endpoint_max_hosts",
            "endpoint_http_max",
            "nuclei_max_targets",
            "nmap_max_services",
            "published_max_sitemap_fetches",
            "dns_verify_max",
            "wayback_max_urls",
            "wayback_max_hosts",
            "dnssec_walk_max_steps",
            "published_max_bytes",
        ):
            if int(getattr(self, campo)) < 0:
                raise ConfigError(f"{campo} não aceita valor negativo (0 = sem teto)")
        modos = ("published", "crawl", "off")
        if str(self.endpoint_discovery_mode or "").strip().lower() not in modos:
            raise ConfigError(
                f"endpoint_discovery_mode inválido: {self.endpoint_discovery_mode!r} "
                f"(use {' | '.join(modos)})"
            )
        if int(self.endpoint_depth) < 0:
            raise ConfigError("endpoint_depth deve ser >= 0 (0 = sem teto prático)")
        if int(self.discovery_close_rounds) < 0:
            raise ConfigError("discovery_close_rounds não aceita valor negativo (0 = desligado)")

        modos_nuclei = ("product", "findings", "off")
        if str(self.nuclei_mode or "").strip().lower() not in modos_nuclei:
            raise ConfigError(
                f"nuclei_mode inválido: {self.nuclei_mode!r} (use {' | '.join(modos_nuclei)})"
            )

        from .speed import profile_names

        if str(self.speed_profile or "").strip().lower() not in profile_names():
            raise ConfigError(
                f"speed_profile inválido: {self.speed_profile!r} "
                f"(use {' | '.join(profile_names())})"
            )
        if str(self.endpoint_strategy or "").strip().lower() not in (
            "breadth-first",
            "depth-first",
        ):
            raise ConfigError(
                "endpoint_strategy deve ser 'breadth-first' ou 'depth-first'"
            )
        return self

    def hash(self) -> str:
        """Hash dos parâmetros que afetam o resultado (para proveniência)."""
        payload = asdict(self)
        for volatile in ("home", "data_dir", "reports_dir", "db_path", "env"):
            payload.pop(volatile, None)
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, default=str).encode()
        ).hexdigest()[:16]

    def tool_summary(self) -> dict[str, str | None]:
        return {name: self.tool(name) for name in KNOWN_TOOLS}

    # ------------------------------------------------------------------ carregamento

    @classmethod
    def load(
        cls,
        home: str | Path | None = None,
        config_file: str | Path | None = None,
        overrides: dict | None = None,
    ) -> "Config":
        base = Path(home or os.environ.get("ASM_HOME") or ".")
        path = Path(config_file) if config_file else base / "config.json"
        data: dict = {}
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ConfigError(f"config.json inválido ({path}): {exc}") from exc
            if not isinstance(data, dict):
                raise ConfigError(f"config.json deve conter um objeto JSON ({path})")

        # ignora chaves puramente documentais (ex.: "_comment")
        data = {k: v for k, v in data.items() if not k.startswith("_")}

        valid = {f.name for f in fields(cls)} - {"home"}
        unknown = sorted(set(data) - valid)
        if unknown:
            logger.warning(
                "chaves desconhecidas em %s (ignoradas): %s", path, ", ".join(unknown)
            )
        # perfil de velocidade como BASE: defaults -> perfil -> config do operador -> CLI.
        # Chave explícita no config SEMPRE vence o perfil (senão o operador perde o controle).
        from .speed import profile_values

        escolhido = str(
            (overrides or {}).get("speed_profile")
            or data.get("speed_profile")
            or "normal"
        ).strip().lower()
        kwargs = {**profile_values(escolhido), **{k: v for k, v in data.items() if k in valid}}
        for key, value in (overrides or {}).items():
            if value is not None:
                kwargs[key] = value
        cfg = cls(home=base, **kwargs)
        cfg.config_file = path  # type: ignore[attr-defined]
        return cfg.validate()

    def save(self, path: str | Path) -> Path:
        payload = asdict(self)
        for key in ("home", "data_dir", "reports_dir", "db_path"):
            payload[key] = str(payload[key])
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        return out


EXAMPLE_CONFIG: dict = {
    "_comment": (
        "auto_asm — configuração. Campos omitidos usam o default. "
        "tools.* sobrescreve o caminho do executável (senão busca no PATH). "
        "Este arquivo é gerado de asm/config.py:EXAMPLE_CONFIG (não edite à mão)."
    ),
    "tools": {name: "" for name in KNOWN_TOOLS},
    "env": {},
    "tool_timeout_s": 43200,
    "progress_interval_s": 30,
    "step_idle_timeout_s": 1800,
    "speed_profile": "normal",
    "observe_batch_lines": 200,
    "version_timeout_s": 20,
    "subfinder_all": True,
    "subfinder_provider_config": "",
    "subfinder_sources": [],
    "subfinder_exclude_sources": [],
    "subfinder_threads": 20,
    "subfinder_timeout_s": 30,
    "dnsx_types": DEFAULT_DNSX_TYPES,
    "dnsx_threads": 100,
    "dnsx_rate_limit": 0,
    "dnsx_resolvers": "",
    "dnsx_asn": False,
    "dnsx_cdn": True,
    "dnsx_timeout_s": 5,
    "dnsx_retry": 2,
    "known_paths_enabled": True,
    "known_verify_max": 0,
    "known_verify_threads": 10,
    "known_verify_rate_limit": 20,
    "known_verify_timeout_s": 12,
    "known_verify_retries": 2,
    "known_verify_step_timeout_s": 43200,
    "known_groups": "exposicao,diagnostico,admin,api,estado",
    "baseline_enabled": True,
    "baseline_path": "/.asm-baseline-7f3a9c-nao-existe",
    "dns_verify": True,
    "dns_verify_max": 0,
    "dns_verify_threads": 20,
    "dns_verify_timeout_s": 4,
    "dns_control_names": ["one.one.one.one", "dns.google"],
    "vantage_label": "",
    "provider_ranges_dir": "",
    "asn_db": "",
    "range_fetch_timeout_s": 180,
    "http_threads": 50,
    "http_rate_limit": 100,
    "http_timeout_s": 12,
    "http_retries": 2,
    "http_probe_ports": "",
    "http_follow_redirects": False,
    "http_tls_grab": False,
    "http_user_agent": "",
    "http_include_headers": True,
    "http_include_chain": False,
    "tls_threads": 40,
    "tls_step_timeout_s": 43200,
    "tls_timeout_s": 15,
    "tls_retry": 5,
    "tls_grab_certs": False,
    "tcp_gate_enabled": True,
    "tcp_gate_timeout_s": 5,
    "port_scan_control": [],
    "scan_ipv6": False,
    "tls_ports": "443",
    "discovery_close_rounds": 2,
    "endpoint_discovery_mode": "crawl",
    "endpoint_depth": 0,
    "endpoint_max_hosts": 0,
    "endpoint_rate_limit": 15,
    "endpoint_host_rate_limit": 1,
    "endpoint_retry": 2,
    "endpoint_strategy": "breadth-first",
    "endpoint_concurrency": 5,
    "endpoint_request_timeout_s": 10,
    "endpoint_step_timeout_s": 43200,
    "endpoint_queue_mode": "fair",
    "published_groups": "core,extended,emerging",
    "published_threads": 10,
    "published_rate_limit": 30,
    "published_timeout_s": 12,
    "published_retries": 2,
    "published_step_timeout_s": 43200,
    "ua_gate_enabled": True,
    "ua_gate_tcp_probe": True,
    "ua_gate_connect_timeout_s": 3,
    "ua_gate_probe_threads": 50,
    "ua_gate_user_agent": "",
    "ua_gate_max": 0,
    "ua_gate_threads": 6,
    "ua_gate_rate_limit": 10,
    "ua_gate_timeout_s": 12,
    "ua_gate_retries": 2,
    "ua_gate_step_timeout_s": 43200,
    "whatweb_enabled": True,
    "whatweb_aggression": 1,
    "whatweb_threads": 10,
    "whatweb_open_timeout_s": 15,
    "whatweb_read_timeout_s": 30,
    "whatweb_max": 0,
    "whatweb_step_timeout_s": 43200,
    "published_max_bytes": 0,
    "published_fetch_sitemaps": True,
    "published_max_sitemap_fetches": 0,
    "endpoint_http_max": 0,
    "endpoint_http_rate_limit": 20,
    "endpoint_http_threads": 10,
    "endpoint_http_timeout_s": 12,
    "endpoint_http_retries": 2,
    "endpoint_http_step_timeout_s": 43200,
    "endpoint_edge_max_bytes": 4096,
    "nuclei_mode": "product",
    "nuclei_templates_dir": "",
    "nuclei_findings_tags": "exposure,misconfig,ssl,takeover",
    "nuclei_findings_severity": "critical,high,medium,low,info",
    "nuclei_max_targets": 0,
    "nuclei_reuse_days": 0,
    "nuclei_rate_limit": 30,
    "nuclei_concurrency": 10,
    "nuclei_timeout_s": 10,
    "nuclei_retries": 1,
    "nuclei_step_timeout_s": 43200,
    "audit_window": 10,
    "audit_collapse_factor": 0.35,
    "audit_suspect_factor": 0.7,
    "audit_min_inputs": 20,
    "audit_input_tolerance": 0.5,
    "audit_hard_floor": 0.05,
    "audit_max_inconclusive": 0.25,
    "ptr_lookup_enabled": True,
    "ptr_lookup_mode": "declared",
    "ptr_lookup_threads": 50,
    "ptr_lookup_rate_limit": 50,
    "ptr_lookup_observed_runs": 10,
    "ptr_lookup_verify": True,
    "ptr_lookup_verify_max": 0,
    "ptr_lookup_promote": True,
    "ptr_lookup_promote_max": 0,
    "ptr_lookup_block_prefix": 24,
    "ptr_lookup_block_reuse_days": 0,
    "ptr_lookup_max_blocks": 0,
    "ptr_lookup_max_addresses": 0,
    "ptr_lookup_step_timeout_s": 3600,
    "ptr_axfr_enabled": False,
    "dnssec_walk_enabled": True,
    "dnssec_walk_max_steps": 0,
    "dnssec_walk_timeout_s": 15,
    "dnssec_walk_step_timeout_s": 3600,
    "wayback_enabled": True,
    "wayback_providers": "wayback,commoncrawl,otx,urlscan",
    "wayback_include_paths": True,
    "wayback_max_urls": 0,
    "wayback_max_hosts": 0,
    "wayback_threads": 2,
    "wayback_timeout_s": 45,
    "wayback_step_timeout_s": 3600,
    "carryover_enabled": True,
    "carryover_max_dead_days": 30,
    "carryover_layers": "hosts,endpoints,ips,services",
    "ptr_axfr_zone": "",
    "ptr_axfr_step_timeout_s": 600,
    "nmap_sweep_enabled": True,
    "nmap_sweep_block_prefix": 27,
    "nmap_sweep_ports": "core,moderno",
    "nmap_sweep_timing": "-T3",
    "nmap_sweep_min_parallelism": 50,
    "nmap_sweep_max_retries": 3,
    "nmap_sweep_max_rate": 0,
    "nmap_sweep_host_timeout_s": 300,
    "nmap_sweep_max_blocks": 0,
    "nmap_sweep_observed_runs": 10,
    "nmap_sweep_block_reuse_days": 0,
    "nmap_sweep_max_addresses": 0,
    "nmap_sweep_gate_every_blocks": 25,
    "nmap_sweep_step_timeout_s": 43200,
    "nmap_scan_type": "T",
    "nmap_service_detection": True,
    "nmap_version_light": True,
    "nmap_timing": "-T3",
    "nmap_max_retries": 3,
    "nmap_identify_reuse_days": 7,
    "nmap_max_services": 0,
    "nmap_timeout_s": 900,
    "nmap_host_timeout_s": 300,
    "wildcard_labels": 5,
    "wildcard_threshold": 4,
    "wildcard_keep_sourced": True,
    "max_value_len": 4096,
}
