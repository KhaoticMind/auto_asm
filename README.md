# auto_asm

Plataforma de **ASM (Attack Surface Management)** autocontida: executa ferramentas
open-source em sequência, persiste tudo num **banco canônico SQLite** e permite
comparar rodadas para ver como o ambiente externo mudou.

Sem dependências além da biblioteca padrão do Python (decidido assim para rodar em
ambiente isolado/air-gapped, sem `pip install`).

> **Documentação técnica:** `AGENTS.md` é a visão geral do projeto — objetivo,
> arquitetura, modelo de dados, invariantes, guardrails, como rodar e como
> estender. O histórico detalhado de desenvolvimento (decisões com medições,
> lições aprendidas, rodadas reais, log de sessões) é memória de trabalho **não
> publicada**: vive no arquivo local `DEVLOG.md` (`.gitignore`). Quem retomar o
> projeto neste diretório começa pelo `DEVLOG.md` §0-bis.

## O que é / o que não é

**É** um orquestrador de coleta com modelo de dados auditável: cada fato guarda
proveniência (ferramenta, versão, linha de comando, hash do input e do output bruto),
tem presença registrada por rodada e histórico de vigência. Executa nas camadas 0, 1 e 2
descritas abaixo. **Não habilita, por padrão, nada que altere o alvo ou tente acesso**
(força bruta, exploração, credenciais) — ver “Tiers”.

## Tiers: até onde o software mede

O **tier é propriedade da ferramenta**, não do alvo, e o escopo declara o **teto** da
rodada (`tier_max`). O executor **recusa** qualquer passo acima do teto, e a CLI só
consegue **reduzir**.

| Tier | O que é | Exemplos implementados | Estado |
|---|---|---|---|
| **0** | Descoberta **passiva**: só consulta terceiros; nada é enviado ao alvo | enumeração de subdomínios (CT logs, passive DNS), URLs históricas no Web Archive | ✅ |
| **1** | Reconhecimento **ativo e somente-leitura**: fala com a superfície do alvo e mede | DNS, HTTP/TLS, crawl raso, arquivos declarados, caminhos conhecidos, DNS reverso, DNSSEC/zona | ✅ |
| **2** | **Varredura**: sonda portas e confirma exposição conhecida | varredura de portas por bloco, serviço/versão, templates de exposição/misconfig/TLS/takeover | ✅ |
| **3** | **Exploração / credenciais**: tenta acesso, altera estado ou prova falha ativa | força bruta, fuzz destrutivo, exploração de RCE/SQLi, credenciais vazadas | 🚫 não habilitado |

**Por que o tier 3 não vem habilitado:** ele exige interação que altera o alvo ou tenta
acesso, com risco jurídico (acesso não autorizado tem repercussão penal) e operacional
(lockout/DoS). É **outro projeto**, com autorização própria.

O software, porém, **modela** o tier 3: cada coletor declara seu `tier`, o `policy.py`
recusa o passo quando ele passa do teto, e `--allow-unauthorized` só existe para
laboratório. Adicionar um coletor tier 3 é declarar `tier = 3` e ter a ROE explícita no
escopo — a arquitetura suporta; a decisão é do operador.

Guardrails que valem em qualquer tier:
- `authorization_ref` (a ROE) é obrigatório para tier ≥ 1;
- `tier_max` é declarado no escopo — mudar a autorização depois **não** altera rodada antiga
  (o escopo é *snapshot* por rodada);
- **IP só entra no escopo por CIDR explícito.** Faixa derivada de dado (SPF, ASN, reverso)
  entra como inventário, nunca como alvo.

## Estado atual

| Passo | Ferramenta | Tier | Situação |
|---|---|---|---|
| 1 | `subfinder` (enumeração passiva) | 0 | ✅ implementado |
| 1b | `wayback` (`gau`: URLs históricas — Web Archive/Common Crawl) | 0 | ✅ implementado |
| 2 | detector de wildcard DNS (rótulos aleatórios) | 1 | ✅ implementado |
| 2 | `dnsx` (A/AAAA/CNAME/NS/MX/TXT/SOA/CAA) | 1 | ✅ implementado |
| 2 | **gate de saúde de DNS** (controle obrigatório) | 1 | ✅ implementado |
| 2 | **classificação de provedor/ASN** (derivação offline) | — | ✅ implementado |
| 2 | normalização, exclusões, SCD2, diff, relatório, export | — | ✅ implementado |
| 3 | `httpx` + `tlsx` (HTTP, tecnologias, certificados, SAN) | 1 | ✅ implementado |
| 3b | `gowitness` (screenshot) | 1 | 🟡 instalado; coletor pendente |
| 3c | atribuição de serviço/SO (derivação) | — | ✅ implementado (`asm annotate --only fingerprints`) |
| 4 | `nmap_sweep` (varredura por bloco) + `nmap -sT -sV` (serviço) + gate de TCP por socket | 2 | ✅ validado em rodada real |
| 5 | `nuclei` (confirmação por workflow do produto / templates de exposição) | 2 | ✅ validado em rodada real |
| 3d | `dnssec_walk` (DNSSEC: NSEC/NSEC3/black-lies; enumera a zona quando possível) | 1 | ✅ implementado |
| 6 | integração com inventário interno (CMDB) | — | ❌ fora de escopo: este ASM mede **de fora da rede** |
| 7 | planejador LLM sobre views read-only + MCP | — | ⏳ roadmap |

## Instalação e reprodutibilidade

O `auto_asm` **não tem dependência de terceiro** — só a biblioteca padrão do Python
(≥ 3.10). As dependências são as **ferramentas externas** que ele orquestra, e há um
script idempotente para todas:

```bash
scripts/install-tools.sh --check            # só relata o que falta (não instala)
scripts/install-tools.sh                    # instala o que falta, do zero
scripts/install-tools.sh --offline /mnt/usb # ambiente isolado: usa binários já baixados
```

O script detecta o gerenciador de pacotes (apt/dnf/pacman/apk/zypper/brew), instala
`nmap`, `dig` (dnsutils/bind-utils/bind-tools), `whatweb`, Go, o `pdtm` (ProjectDiscovery),
as ferramentas PD (`subfinder`, `dnsx`, `httpx`, `tlsx`, `katana`, `nuclei`), o `gau` e os
templates do nuclei — e **pula o que já existe**. No fim ele imprime o relatório e roda
`asm tools`.

Debian 13.7 nativo foi verificado com Python 3.13. Depois da instalação, inclua
`~/.pdtm/go/bin` e `~/.local/bin` no `PATH` do shell ou configure os caminhos em
`tools` no `config.json`; confirme com `python3 -m asm tools` fora do instalador.
Uma mudança de máquina ou de rede deve receber um novo `vantage_label` quando
alterar o ponto de observação.

**Ambiente isolado (sem egress):** rode com `--offline DIR`, onde `DIR` tem os binários
(`subfinder`, `dnsx`, `httpx`, `tlsx`, `katana`, `nuclei`, `gau`, `pdtm`) e opcionalmente
um `nuclei-templates/`. Nada é baixado. O `asm tools` sempre mostra o que ficou faltando —
em vez de o problema aparecer no meio de uma rodada.

### Windows: use WSL2 (ou um VPS Linux)

| cenário | viável? | por quê |
|---|---|---|
| **WSL2** | ✅ **recomendado** | é Linux: tudo funciona, incluindo a suíte de testes. Único cuidado: o NAT do WSL2 afeta o tier 2 (ver `AGENTS.md` §4.4, invariante 18). |
| **Windows nativo** | ⚠️ parcial | o *pipeline* roda (Python + SQLite são portáveis), mas: (a) o script de testes depende de permissão de arquivo POSIX e de executáveis **sem extensão** (as ferramentas falsas), então a suíte não roda — você perde a rede de proteção; (b) a descoberta de resolver lê `/etc/resolv.conf`, então é obrigatório definir `dnsx_resolvers` no `config.json`; (c) `dig` e `nmap` exigem instalações separadas para Windows. |
| **Linux nativo / VPS** | ✅ | use saída externa identificada e estável para comparar rodadas (D25). |

## Quickstart

```bash
# 0. ferramentas (instala/verifica tudo que o projeto orquestra)
scripts/install-tools.sh --check
python -m asm tools

# 1. cria banco, migrations e arquivos de exemplo
python -m asm init

# 2. edite o escopo: domínios, CIDRs e authorization_ref (ROE)
cp scope.example.json scope.json
$EDITOR scope.json

# 3. rodada (um dry-run primeiro é sempre boa ideia)
python -m asm scan --scope scope.json --dry-run
python -m asm scan --scope scope.json --report

# 4. depois de rodar de novo, veja o que mudou
python -m asm runs
python -m asm diff --from 1 --to 2
python -m asm diff --json > mudancas.json

# 5. provedor/ASN: baixa as bases uma vez e classifica (inclusive rodadas antigas)
python -m asm fetch-ranges
python -m asm annotate --all

# 5. investigue um ativo (estado atual + histórico de vigência)
python -m asm show api.exemplo.com.br

# 6. rodada autocontida para entregar/arquivar
python -m asm export --run 2 --out rodada-2.sqlite3
```

## App web do analista (opcional — `asm serve`)

Uma view **somente-leitura** do banco canônico para explorar a superfície de ataque
medida: visão geral (postura da rodada, alertas do que exige ação, distribuição por
provedor/ASN, etapas de coleta e cobertura), ativos (tabela filtrável com **dossiê
por host**: DNS, HTTP, TLS, endpoints, fingerprint, histórico de vigência e a
proveniência de cada fato) e **achados** (lista priorizada com drill-down: alvo,
evidência e SQL de reconferência — cada alvo abre o dossiê). A tela de ativos
exporta **CSV com os filtros ativos** (todas as linhas do filtro, não só a
página visível; `;` + BOM UTF-8, abre direto no Excel pt-BR). A tela **IPs** é a
visão de endereço (portas/serviços por IP, PTR, cobertura de bloco — medido ×
não medido) e **Mudanças** navega o diff entre o par de rodadas escolhido,
com **digest prático** no topo — veredito de uma linha + cards acionáveis
(superfície nova/perdida, rotação de endereços, flips de postura HTTP, TLS,
stack, superfície medida) e o ruído contado à parte — avisando quando o par
não é comparável (escopo/tier/política). A URL carrega o
estado (deep links): aba, rodada, filtros, par de rodadas e dossiê aberto são
compartilháveis. Rodadas parciais (em andamento, interrompidas, planejadas) são
**anunciadas como tales** — a UI nunca apresenta medição incompleta como
ambiente limpo.
Todo número da tela é reconferível por SQL — o relatório e a UI leem o mesmo banco.

A interface é uma **camada opcional**: o núcleo continua sem dependências externas.
Ela usa o Flask de um **venv local** no projeto (nada é instalado no sistema):

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-serve.txt
python3 -m asm serve            # http://127.0.0.1:8765
```

`asm serve` re-executa sozinho no interpreter do `.venv` quando o python atual não
tem o Flask; sem o venv, o comando explica a instalação e o resto da ferramenta
(scan, relatório, diff, export) funciona normalmente.

Postura: conexão SQLite `mode=ro` (a UI nunca escreve no banco), bind em
`127.0.0.1` por default — o banco contém dado sensível, expor fora do loopback é
decisão explícita (`--host`). A UI é responsiva com tema claro/escuro (toggle no
topo); a biblioteca de gráficos (Chart.js) é **vendorizada** em
`asm/webapp/static/vendor/` — sem CDN em runtime, a ferramenta funciona em
ambiente isolado.

## Arquitetura

```
                    ┌──────────────────────── scope.json (autorização, tiers, faixas)
                    ▼
  collectors/  ─ subfinder ─ wildcard_dns ─ dnsx ─► (passos futuros)
                    │            │           │
                    └────────────┴───────────┴──► Runner  ── guarda de escopo/tier
                                                   │           proveniência (tool_runs)
                                                   │           output bruto em disco (sha256)
                                                   ▼
                                              Store (SQLite)
                                    run_observations  (verdade por rodada)
                                    attribute_history (SCD2, o que mudou quando)
                                    entities          (ativos + exclusion_reason)
                                                   │
                          ┌────────────────────────┼───────────────────────┐
                          ▼                        ▼                       ▼
                     normalize/             diff.py                 report.py
                (wildcard, escopo,      (A vs B, por conjunto)   (Markdown auditável)
                 supressão, flags)              │
                                                ▼
                                    export.py → SQLite por rodada
```

`data/runs/run-NNNN/` guarda, para auditoria: a lista de alvos de cada passo
(`NN-step.in`), o stdout bruto (`NN-step-tool.jsonl`) e o stderr.

**Carry-over entre rodadas**: a fonte passiva pisca entre rodadas, e uma rodada
que depende só do que ela trouxe hoje transforma esse piscar em "desaparecido"
falso. Antes do `dnsx`, do `endpoint_http`, do `ptr_lookup` e do `nmap`, o
pipeline semeia candidatos da memória (`asm/carryover.py`): hosts já
resolvidos, caminhos vivos, IPs que já tiveram reverso e `(ip, porta)`
abertos em rodadas anteriores — **re-medidos** com procedência explícita
(`source=carryover:run-N`); a memória nunca copia fato vivo. IPs só em
`ptr_lookup_mode=observed` e só em CIDR explícito; serviços só com o gate de
TCP aprovado. Aposentadoria em **dias** (`carryover_max_dead_days`, default
30): vida além da janela + medição negativa posterior tira o candidato da
semente — nada é apagado, e se o ASM ficar parado além da janela nada aposenta
no escuro (a próxima rodada re-mede).

## Modelo de dados

Três afirmações centrais:

1. **`run_observations` é a verdade por rodada.** Append-only, chave primária
   `(run_id, entity_key, attribute, value)`. Diz o que existia em cada rodada — e,
   por ausência, o que **não** existia.
2. **`attribute_history` é o histórico de vigência (SCD2 lite).** Cada linha é um
   span de presença *consecutiva* do mesmo valor para `(entidade, atributo)`:
   `valid_from_run` = rodada em que passou a valer, `valid_to_run` = rodada em que
   deixou de valer (`NULL` = vigente).
3. **`tool_runs` é a proveniência.** Ferramenta, versão, `argv` exato, contagem e
   hash dos alvos, exit code, duração, caminho e sha256 do output bruto.

Consequência prática: **"o que mudou na rodada N"** é consulta, não comparação de
arquivos.

```sql
-- o que nasceu/entrou em vigor na rodada 7
SELECT entity_key, attribute, value FROM attribute_history WHERE valid_from_run = 7;
-- o que deixou de ser observado na rodada 7
SELECT entity_key, attribute, value FROM attribute_history WHERE valid_to_run = 7;
```

### Identidade dos ativos (`entity_key`)

Chave textual determinística, para que a mesma coisa vista por ferramentas
diferentes (ou grafias diferentes) seja a mesma entidade:

| Tipo | Formato | Exemplo |
|---|---|---|
| domínio | `domain:<domínio>` | `domain:exemplo.com.br` |
| host | `host:<fqdn ou ip>` | `host:api.exemplo.com.br` |
| IP | `ip:<ip canônico>` | `ip:2001:db8::1` |
| serviço (futuro) | `service:<ip>:<porta>/<proto>` | `service:203.0.113.10:443/tcp` |

`WWW.Exemplo.COM.`, `www.exemplo.com:443` e `*.www.exemplo.com` colapsam na mesma
chave; IDN vira punycode; IPv4-mapped e zona de IPv6 são normalizados.

### Vocabulário de atributos (parcial)

`a`, `aaaa`, `cname`, `ns`, `mx`, `txt`, `soa`, `caa`, `dns_status`, `parent_domain`,
`source` (ex.: `subfinder:crtsh`), `asn`/`asn_org`/`asn_country`, `cdn`, `flag`
(`wildcard_dns_match`, `no_dns`), `excluded` (motivo), `scope`, `role`,
`wildcard_detected`, `wildcard_ip`, `wildcard_cname`, `family`.

### Exclusões são marcadas, nunca apagadas

`entities.exclusion_reason` (`out_of_scope`, `wildcard_dns`, `suppressed`) filtra
consultas, mas a evidência permanece e a exclusão vira observação (`excluded`), o que
a torna **auditável e visível no diff**.

## Lições da primeira rodada real

Rodada de validação contra `example.com` (RFC 2606) — 3 rodadas, tier 0+1. Três
achados mudaram o código:

**1. Resolver bloqueado produzia 25 mil falsos "sem DNS".** O `dnsx`, sozinho, usa
resolvers públicos; com UDP/53 para fora bloqueado ele não resolveu nada — nem
`one.one.one.one`. Sem gate, a rodada terminou `done` e gravou 25.512 observações
`dns_status = no_answer`: um relatório inteiro de falsos "candidato a subdomain
takeover". Correções: (a) o padrão agora é o **resolver do sistema**
(`/etc/resolv.conf`), que é também o caminho que funciona em rede corporativa; (b) o
**gate de saúde** resolve nomes de controle obrigatórios antes de coletar e **aborta a
rodada** se falharem. Custo do diagnóstico: ~30 s. Custo de não ter o gate: a rodada inteira.

**2. Fontes passivas são voláteis.** Duas enumerações idênticas, com 2 s de intervalo:
25.531 e 25.514 nomes, com **424 nomes só na primeira e 407 só na segunda (3,2% de
churn)**. A fonte `anubis` devolvia 22 mil nomes placeholder em massa. Correções:
`subfinder_exclude_sources` (via `-es`) e, mais importante, o diff agora **separa
"novo ativo" de "nome novo sem evidência de DNS"**.

**3. Nem todo churn é do alvo.** Mesmo após curar a fonte ruidosa, a comparação
entre duas rodadas idênticas mostrou 13% de nomes trocando: quase tudo sem
resolução. Números reais da rodada 2→3: **487 novos ativos, dos quais 0 têm
registro DNS**. Um alerta de "487 ativos novos" seria inútil; "0 novos com
evidência" é a informação acionável.

**4. Enriquecimento por API falha em silêncio.** O `dnsx -asn` devolveu JSON válido,
sem erro e **sem nenhum campo `asn`** — o relatório diria "0 provedores" como se fosse
medição. O mesmo aconteceu com `asnmap` e com o link de ServiceTags do Azure. Por isso a
classificação de provedor é offline (bases baixadas com `asm fetch-ranges`) e sempre
registra o método usado.

O que restou de valor real na validação: `example.com` resolve para Cloudflare
(4 IPs), NS `elliott/hera.ns.cloudflare.com`, `v=spf1 -all` (postura correta) e um
**TXT de verificação de domínio órfão** (`_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9`) — o tipo
(pequeno) de achado que a ferramenta deve destacar.

## Classificação de provedor / ASN

O relatório traz a **distribuição percentual de hosts por provedor/ASN**, com
denominador explícito (hosts com resolução; os sem DNS ficam fora). Exemplo real
(rodada 7, escopo do cliente, 901 hosts com resolução):

| provedor | hosts | % |
|---|---|---|
| Faixa própria do cliente | 603 | 66,2% |
| AWS | 119 | 13,1% |
| não classificado | 51 | 5,6% |
| Google Cloud | 38 | 4,2% |
| Microsoft Azure | 29 | 3,2% |
| IP interno (não roteável) | 23 | 2,5% |

**Tudo offline e determinístico**, em ordem de precedência — e o relatório mostra o
*método* de cada linha (`asn_org` 77%, `cname` 14,5% no exemplo):

1. **IP interno** (`internal`): RFC1918/CGNAT/ULA. Faixas de documentação/loopback viram
   `reservado`, que é categoria diferente.
2. **CNAME** (`cname`): sufixo do destino (`.elb.amazonaws.com` → AWS).
3. **CDN** (`cdn`): base de CDNs embutida no `dnsx` (sem rede).
4. **Organização do ASN** (`asn_org`): base local `iptoasn` (número, país, organização).
5. **Faixa publicada** (`ip_range`): AWS `ip-ranges.json`, GCP `cloud.json`, Cloudflare,
   Azure ServiceTags, ou seus próprios `cidr<TAB>provedor`.

```bash
python -m asm fetch-ranges            # baixa as bases (não precisa de internet depois)
python -m asm annotate --all          # classifica TODAS as rodadas já coletadas
python -m asm annotate --run 7 --json # só a rodada 7
```

Por que não usar `dnsx -asn`: ele **falha em silêncio** (devolve JSON válido sem o campo
`asn` e sem erro) — o relatório diria "0 provedores" como se fosse medição. As listas
baixadas podem ser copiadas para o ambiente isolado (`data/provider_ranges/`); sem elas, a
classificação cai para CNAME/CDN/IP interno e continua funcionando.

## Decisões de projeto (e o que foi descartado)

| Decisão | Por quê |
|---|---|
| **Um banco canônico, não um banco por rodada** | N bancos viram N esquemas irreconciliáveis, sem histórico e sem migração. `asm export --run N` gera o banco por rodada como *view materializada*. |
| **Rodada = `run_id`** | Diff, proveniência e auditoria viram SQL. |
| **Exclusão recalculada a cada rodada** | Se `exclusion_reason` persistisse, um ativo excluído deixaria de ser coletado e apareceria como "desaparecido" — falso positivo grave. |
| **Diff de atributo é por conjunto, não valor-a-valor** | `ns`, `mx` e `a` são multivalorados: comparar par a par inventa `ns1 → ns2` e `ns2 → ns1`. A mudança é expressa como `removidos=[...] adicionados=[...]`. |
| **Span que reaparece não é reaberto** | Novo valor de volta = novo span (`valid_from_run` novo). Evita mentir sobre lacunas; a presença exata por rodada está em `run_observations`. |
| **Gate de wildcard antes de tudo** | Sem isso, `*.cliente.com` em CDN faz a enumeração inventar milhares de subdomínios falsos. |
| **`wildcard_keep_sourced = true`** (default) | Host com evidência independente (fonte passiva, MX/NS/TXT/SOA) não é descartado por apenas "bater" com o IP do wildcard. |
| **Alvo fora do escopo nega o lote** | O executor revalida os alvos antes de cada subprocesso (defesa em profundidade, não confia na disciplina do coletor). |
| **Gate de saúde de DNS antes de coletar** | "Não resolve" pode ser o alvo ou o meu resolver. Sem prova de que o caminho funciona, ausência de DNS não é dado — é ruído. |
| **Resolver do sistema por padrão** | Em rede corporativa o egress DNS para resolvers públicos costuma ser bloqueado; usar o resolver da casa também evita vazar consulta. |
| **Diff priorizado por evidência** | Nome novo sem registro DNS é artefato de fonte passiva, não ativo. O relatório separa os dois e mostra primeiro o que tem evidência. |
| **`chain` de dry-run não serve de base de diff** | Comparar com um plano é ruído. `latest_run_id`/`previous_run_id` ignoram rodadas `planned`. |
| **Valores truncados em 4096 chars** | TXT/DKIM gigantes não devem inchar o banco; o bruto fica no arquivo de evidência. |
| **Zero dependências** | Ambiente corporativo/isolado; `sqlite3`, `argparse`, `ipaddress`, `fnmatch` bastam. |

## Guardrails de escopo e autorização

* `authorization_ref` (número da ROE/autorização) é **obrigatório** para qualquer
  passo de tier ≥ 1 — senão a rodada nem começa (`--allow-unauthorized` existe
  apenas para laboratório).
* `tier_max` no escopo limita a agressividade; a CLI só consegue **reduzir**,
  nunca aumentar. Tier é propriedade da ferramenta, não do operador.
* IPs só entram no escopo por **CIDR explícito**. IP resolvido a partir de um host do
  escopo é registrado (elo nome→IP), mas não autoriza varredura de porta: CDN e
  SaaS compartilham IP com terceiros.
* `exclude_hosts`/`exclude_cidrs` + `suppress` para falsos positivos e riscos aceitos.

Tiers: `0` passivo · `1` leve (DNS/HTTP) · `2` ativo (portscan/vuln) · `3` intrusivo
(credenciais/exploração — **fora do escopo deste projeto por decisão de risco**).

## Referência da CLI

```
asm [--home DIR] [--config ARQ] [--db ARQ] [--data-dir DIR] [-v|-q] [--json] COMANDO

init [--force]                     cria banco, migrations e arquivos de exemplo
tools                              ferramentas detectadas, tier e versão
scan --scope ARQ [--only a,b] [--skip c] [--max-tier N] [--dry-run]
     [--report] [--max-rows N] [--notes TXT] [--allow-unauthorized] [--skip-dns-health]
runs [--limit N]                   lista rodadas
diff [--from N] [--to N]           compara duas rodadas
report [--run N] [--from N] [--no-diff] [--out ARQ] [--max-rows N]
show TERMO [--limit N]             ativo: estado atual + histórico encerrado
sql "SELECT ..."                   consulta somente-leitura (uma instrução)
export [--run N] [--out ARQ]       SQLite autocontido da rodada
suppress add PADRÃO --reason TXT [--attribute A] [--expires AAAA-MM-DD]
suppress list [--all]
annotate [--run N | --all]              classifica provedor/ASN de rodadas já coletadas
fetch-ranges [--source aws,gcp,cloudflare,azure,asn,all]
```

## Consultas úteis (futura superfície do LLM)

```sql
-- hosts expostos hoje, com IP e fontes
SELECT e.label, o.attribute, o.value
FROM entities e JOIN run_observations o ON o.entity_key = e.entity_key
WHERE o.run_id = 2 AND e.exclusion_reason IS NULL AND e.entity_type = 'host'
ORDER BY e.label;

-- todos os IPs que um host já usou (histórico de vigência)
SELECT value, valid_from_run, valid_to_run FROM attribute_history
WHERE entity_key = 'host:api.exemplo.com.br' AND attribute = 'a' ORDER BY id;

-- registros descobertos em fonte passiva que não resolvem (candidatos a takeover)
SELECT e.label FROM entities e JOIN run_observations o ON o.entity_key = e.entity_key
WHERE o.attribute = 'flag' AND o.value = 'no_dns' AND e.exclusion_reason IS NULL;

-- mudanças de IP entre duas rodadas
SELECT b.entity_key, a.value AS antes, b.value AS depois
FROM run_observations a JOIN run_observations b
  ON a.entity_key = b.entity_key AND a.attribute = b.attribute
WHERE a.run_id = 1 AND b.run_id = 2 AND a.attribute = 'a' AND a.value <> b.value;

-- resumo por rodada
SELECT * FROM v_run_summary;
```

Views prontas: `v_run_summary`, `v_clean_entities`, `v_attribute_changes`.

## Como adicionar um coletor

```python
# asm/collectors/httpx.py
from ..keys import host_key
from .base import Collector, CollectorContext

class HttpxCollector(Collector):
    name = "httpx"
    tool = "httpx"
    tier = 1
    requires = ("subfinder",)          # dependência lógica (usada por --only)
    description = "sondagem HTTP: status, título, tecnologias, TLS"

    def targets(self, ctx: CollectorContext) -> list[str]:
        return [r["label"] for r in ctx.store.entities_for_run(ctx.run_id, types=["host"])]

    def argv(self, ctx, input_path):
        return [ctx.runner.tool_path(self.tool), "-l", str(input_path),
                "-json", "-silent", "-nc", "-tech-detect", "-tls-grab", "-duc"]

    def parse(self, ctx, result, inputs):
        for obj in result.json_lines():            # httpx -json
            host = obj["input"]; key = host_key(host)
            yield (key, "host", host, "http_status", str(obj.get("status_code")))
            yield (key, "host", host, "http_title", obj.get("title", ""))
            for tech in obj.get("tech") or []:
                yield (key, "host", host, "tech", tech)
```

Depois registre em `asm/collectors/__init__.py::all_collectors()`. O `Runner` cuida
de escopo, tier, timeout, proveniência e persistência do bruto — o coletor **nunca**
chama `subprocess` diretamente.

**5. Medir mal e reportar como fato é o erro mais caro.** Com `tlsx -timeout 5 -retry 1`,
metade dos hosts apareceu como "falha de TLS" — retestando com timeout maior, todos
passaram. E um `JOIN ... ON o.entity_key = o.entity_key` (um caractere errado) virou produto
cartesiano silencioso: a função devolvia 2317 "hosts" onde a mesma consulta digitada à mão
dava 898. Dois métodos que ficam: **desconfie de agregação boa demais** e **quando dois
caminhos discordam, compare a string SQL byte a byte**.

## Web e certificados (etapa 3)

Além de DNS, a rodada coleta **HTTP** (`httpx`) e **certificados TLS** (`tlsx`), tier 1 —
não precisa de CIDR novo:

* **HTTP:** status, título, servidor, tecnologias (wappalyzer), CDN, hashes, redirecionamento.
  Só host que **resolveu** é sondado.
* **TLS:** emissor, subject, validade, serial, fingerprint, versão/cipher, JARM, wildcard.
  O relatório deriva **dias para expirar** na hora da geração (o fato guardado é
  `tls_not_after`), então um relatório antigo continua verdadeiro.
* **Descoberta por SAN:** nome que aparece no certificado, está no escopo e não foi
  medido de DNS **nesta rodada** vira ativo e entra no **fechamento do ciclo de
  descoberta** (`dnsx_close` + `httpx_close`/`tlsx_close`): resolvido e caracterizado
  na MESMA rodada, com laço limitado (`discovery_close_rounds`, default 2) — o cert
  lido na caracterização pode revelar SAN novo. O excedente é contado
  (`discovery_close_pendentes`), nunca sumido. Nome de terceiro fora do escopo fica
  como **evidência** (mapa de expansão de escopo); nome de plataforma do provedor
  (`*.azurewebsites.net`) é omitido de propósito.

Duas ressalvas honestas, registradas no próprio relatório:

* **"Falha de handshake TLS" é inconclusivo**, não "certificado inválido": WAF/F5 atrasa ou
  bloqueia handshake de cliente não-navegador.
* **Sem screenshot:** `gowitness` exige Chrome, que não existe neste ambiente (etapa 3b).

Ajuste de custo: `http_threads`, `http_rate_limit`, `http_timeout_s`, `tls_threads`,
`tls_timeout_s`, `tls_retry`, `http_user_agent` (UA identificado — avise o SOC).

## Atribuição de serviço / SO

O relatório traz uma seção **"Atribuição de serviço / SO"** que responde *o que é este
ativo* sem gastar um pacote: correlação dos sinais já coletados (Server, tecnologias, TLS,
JARM, portas, nome) contra um catálogo de regras versionado (`asm/fingerprints.py`).

```bash
python -m asm annotate --run 16 --only fingerprints   # recalcula; vale para rodada antiga
python -m asm annotate --all                          # provedor/ASN + atribuição
```

Quatro dimensões, cada linha com **confiança** (`high` = header/produto; `medium` =
correlação forte; `low` = indício) e **evidência** por host:

| dimensão | exemplo de saída (rodada real) |
|---|---|
| sistema operacional (inferido) | Appliance de rede 5 · Linux/Unix (provável) 3 · Windows Server 1 |
| servidor de aplicação | IIS · nginx · Node.js · Kestrel · OutSystems |
| borda / WAF / balanceador | AWS CloudFront 9 · F5 BIG-IP 5 · AWS ELB 4 · Cloudflare 2 · Azure App Service 2 · Amazon S3 2 |
| **plataforma da aplicação** (atrás do WAF) | Java/.NET/PHP · OutSystems · SharePoint · SAP · Atlassian · Grafana — via **cookie e header**, porque o WAF reescreve o `Server` |
| tipo de serviço (triagem por nome) | **homologação/teste 101** · CMS/site 76 · API 26 · **CI/CD 23** · **VPN 18** · intranet 17 · DNS 9 · FTP 9 · webmail 7 · painel 4 |

Três limites que o próprio relatório declara:

* **Não é medição.** `service_kind` vem do **nome** — serve para priorizar fila, não para
afirmar que o ambiente é de homologação.
* **WAF/CDN mascara a origem.** Quem está atrás de CloudFront/F5/ELB expõe a borda, não o SO:
por isso `os`/`app_server` cobriram só 9 e 2 hosts (e isso é bom sinal).
* Sem sinal de HTTP/TLS e sem nome reconhecível, o host fica sem atribuição (declarado no
relatório: "312 de 1693 hosts receberam atribuição").

## Varredura de porta (tier 2)

Tier 2 exige **CIDR explícito** no escopo (`cidrs`) e `tier_max: 2` — por desenho, varredura
de porta nunca sai de faixa declarada. Na prática: só IP **observado por DNS** e **dentro de
CIDR** é alvo; IP de nuvem/CDN fica fora (no caso do cliente, 401 dos 744 IPs observados são
AWS/CloudFront e não são varridos).

```bash
python -m asm scan --scope scope.json --max-tier 2 --report
```

Três detalhes que só apareceram em campo:

* **CONNECT, não SYN** (`nmap -sT`: SYN cru não retorna em WSL2): em WSL2 com rede espelhada/atrás de NAT o
  SYN cru **não retorna** — o nmap reporta `filtered` para porta comprovadamente aberta.
  Vazão de varredura é limitada por `min_parallelism` × prazo quando o host não responde.
* **`nmap_sweep` sonda em blocos de 32 IPs** (retomável) e `filtered` é INDETERMINADO
  (`800ms`; `800` faz o scan levar 136 s em vez de 3 s).
* **Gate de TCP** (`port_scan_control` no config): antes de varrer, prova que um serviço
  comprovadamente aberto **dentro do escopo** responde. Sem essa prova a rodada **aborta o
  tier 2** — porque "tudo filtrado" costuma ser o caminho do analista, não o alvo.

O relatório ganha a seção **"Serviços expostos"**: top portas, **portas sensíveis**
(22/3389/3306/5432/6379/53/…) com host e produto/versão, e inventário de produtos.
A classificação de sensibilidade é derivada da porta, então vale para rodada já coletada.

## De onde rodar (vantage) — isto é conceitual, não operacional

ASM **externo** mede o que um atacante vê **da Internet**. Isso define o vantage:

| vantage | serve? | por quê |
|---|---|---|
| **VPS/cloud pequena, IP público fixo** | ✅ melhor | mesmo ponto de observação entre rodadas, DNS e egress sob seu controle, sem proxy corporativo |
| link residencial/lab | ✅ serve | funciona, mas resolver/rota do ISP oscilam (já vimos 70% de falha de DNS) |
| segundo vantage (outra região) | ✅ complementar | mostra efeito de GeoDNS/CDN; são **duas** séries de rodadas |
| laptop com VPN / jump host / proxy corporativo | ❌ | dá visão **interna**: WAF pode tratar seu IP como confiável, DNS split-horizon, proxy muda headers — outro projeto, outro escopo |

Cada rodada registra de onde saiu (`vantage_label`, default = hostname). O `asm runs` mostra
a coluna e o **relatório avisa** quando o diff cruza vantages diferentes — senão "mudou o
ambiente" pode ser só "mudei de onde olho".

## Limites de investigação são decisão do operador

Dentro do escopo, `endpoint_max_hosts`, `endpoint_http_max`,
`nuclei_max_targets`, `published_max_sitemap_fetches` e `dns_verify_max` têm **default 0 =
sem teto**. Se quiser um teto, defina (`--set endpoint_http_max=500`) — e o excedente aparece
contado (`*_truncated`), nunca sumido. O prazo da etapa pode interromper uma coleta;
etapas incompletas não devem ser interpretadas como cobertura integral.

## Fila justa do crawl (uma invocação por aplicação)

O crawl (`endpoints`, katana) tem semente por serviço web `(host, porta)`. No default
`endpoint_queue_mode=fair`, **quem agenda somos nós, não o escalonador do katana**: uma
invocação por aplicação, em ordem determinística, com o orçamento da etapa
(`endpoint_step_timeout_s`) **repartido igualmente** entre as apps pendentes — o que uma
app não usa volta para o pool (a fatia é recomputada a cada agendamento).

Isso resolve a enviesamento medido: numa invocação única, o host que gera muitos links
consome o orçamento e os demais ficam rasos; quando o prazo corta, o que fica de fora é
sempre o fim da fila (amostra enviesada, não fatia previsível). Com a fila justa cada
aplicação recebe uma fatia igual, e a retomada (`--resume`) é **por aplicação** — app
completa não é refeita.

**Não é teto novo** (mesma regra de acima): o total da etapa não muda, é divisão do que
já existe. O que não foi iniciado por orçamento esgotado é **contado**
(`endpoint_seeds_not_attempted`) e reportado, nunca sumido. `endpoint_queue_mode=sequential`
traz de volta o comportamento antigo (uma invocação com todas as sementes) como saída
explícita do operador. O modo vai registrado na política da rodada (`endpoint_policy`), então
o audit trata a troca como mudança de desenho, não como queda de rendimento.

## Enumeração passiva: fontes são política declarada

```bash
python3 -m asm scan --scope scope.json --set subfinder_all=false --set subfinder_sources=crtname,crtsh,waybackarchive
```

O default solicita **todas as fontes da versão instalada** (`subfinder_all=true`), cujo
conjunto pode mudar quando a ferramenta é atualizada. Uma lista explícita é opcional e
conflita com `-all`; para usá-la, desligue `subfinder_all` como no exemplo acima.

Fontes que exigem chave de API só produzem com chave no provider-config
(`subfinder_provider_config`); a chave **nunca** entra no `argv`. A rodada registra
`subfinder_provedores_com_chave` e `subfinder_fontes_solicitadas`, para o diff atribuir
mudança de cobertura à fonte, não ao parque.

## Descoberta de tecnologia: motores especializados

```bash
python3 -m asm scan --scope scope.json --set whatweb_aggression=1
```

Duas medições independentes, **1 requisição por alvo** cada: `httpx -td` (base Wappalyzer,
atributo `tech`) e `whatweb -a 1` (1849 plugins, atributo `tech_whatweb`). `tech_by` registra
o motor (`httpx@…`, `whatweb@…`). Não há teto por default (`whatweb_max: 0`).

O **nuclei não descobre tecnologia** (`nuclei_mode=product`): ele confirma só o que os
fingerprints apontaram, usando o workflow do produto (`<produto>-workflow.yaml`) — casamento
por token do nome medido (`F5 BigIP` → `bigip-workflow`). Produto sem workflow instalado
aparece como `nuclei_produtos_sem_workflow` na cobertura.

Por quê (medido na mesma resposta, servidor local): `nuclei -tags tech` = 1216 templates,
≥800 requisições contra UM endpoint e não terminou em 180 s; o `tech-detect.yaml` do nuclei
perdeu WordPress numa página que gritava WordPress; `httpx -td` e `whatweb -a 1` resolveram
o mesmo alvo com uma requisição cada.

## Varredura de portas em blocos (espaço declarado)

```bash
python3 -m asm scan --scope scope.json --max-tier 2 --only nmap_sweep
python3 -m asm scan --resume 12 --only nmap_sweep          # continua de onde parou
```

Este é o **único scanner de porta** do projeto (o `naabu` saiu — D71). `nmap -sT` (CONNECT) em
**blocos de 32 IPs** (`/27`), catálogo `ports@v1` com `full` (1–65535 TCP) por padrão;
os grupos `core`, `moderno` e `ampliado` continuam disponíveis, timing
**`-T3`**, `--max-retries 3`, `--min-parallelism 50`. Cada bloco é **uma invocação** com sua
própria proveniência, e o marcador só é escrito quando o XML cobre todos os endereços e
portas do bloco. Resultado incompleto fica pendente, com fatos parciais preservados.
No `/16`, todas as portas representam mais de 4 bilhões de combinações; o tempo real
pode ser muito longo, e o timeout por host pode resultar em blocos incompletos.

Por que não ser agressivo (medido, mesmo `/27`, 217 portas): `-T4/200/retries 1` = 5 portas
abertas em 15,6 s · `-T4/50/retries 3` = **15** em 85,5 s · varredura rasa com naabu (que saiu
do projeto) = ≥300 s e 3.
O `connect` direto provou que portas marcadas `filtered` estavam abertas: **agressividade compra
tempo com mentira**. Por isso `filtered` entra como **indeterminado** (nunca "fechado"), e a
janela opcional de reuso (`nmap_sweep_block_reuse_days`) pode evitar re-sondar o mesmo
bloco. O default é zero, para medir novamente. Ressondar pode perturbar a medição.

## Nomes por DNS reverso (PTR)

```bash
python3 -m asm scan --scope scope.json --only ptr_lookup                 # faixa declarada (default)
python3 -m asm scan --scope scope.json --only ptr_lookup --set ptr_lookup_mode=observed
python3 -m asm scan --scope scope.json --only ptr_axfr --set ptr_axfr_enabled=true
```

PTR é **afirmação de quem administra o endereço**, não medição nossa — e a relação é **N:N**
(um nome cobre vários endereços). Então: o nome entra como fato do `ip:` com procedência (zona
reversa via SOA + resolver); a **relação** só é afirmada com **ida e volta** (`ptr_veredito`:
`confirmado`, `aponta_outro_ip`, `sem_destino`, `fora_de_escopo`); e **promoção a ativo é
política** (`ptr_lookup_promote`, default desligado) exigindo nome em domínio declarado **e**
dupla prova.

`ptr_lookup_mode=observed` (default) consulta o reverso do que **já conhecemos**;
`declared` consulta **todo o espaço autorizado** — isso é descoberta: escala com o espaço,
retomável por bloco e muda a superfície medida. `ptr_axfr` (transferência de zona) é opt-in
separado: uma requisição devolve o mapa inteiro, mas a recusa é o esperado — e fica registrada.

A cobertura traz o **instrumento de rendimento da fonte**: propostos, novos, novos em escopo,
confirmados, sem destino e custo por nome novo útil — medir antes de adotar (D75).

## A resposta depende de quem pergunta? (gate de identidade)

```bash
python3 -m asm scan --scope scope.json --set ua_gate_enabled=true
```

Medido no parque: o mesmo host responde `403` (AWS ALB) ao User-Agent de um scanner conhecido
e `200` (nginx) a um UA de navegador. O `ua_gate` re-sonda — com **identidade de navegador
declarada e gravada na rodada** — só os hosts onde nosso UA foi negado ou não recebeu resposta,
e classifica: `restrito_ao_cliente` (a medição daquele host com o nosso UA está incompleta;
a tecnologia vista atrás do filtro vai para `ua_gate_tech`), `negado_para_todos` (a recusa é do
vhost) e `inalcancavel` (nem o navegador chega: é o caminho/vantage). O UA entra na régua de
política do audit, então trocar de identidade nunca aparece como "queda de rendimento".

## Caminhos básicos/conhecidos (`known@v1` + `knownsig@v1`)

Dois passos, de propósito: `known_paths` **triaga** (sonda os 37 caminhos e classifica por
status) e `known_verify` **afirma**, buscando o corpo só dos candidatos e casando a
**assinatura de conteúdo** de cada caminho. `200` não é evidência de existência: SPA com
roteamento no cliente, página de erro do IIS devolvendo `200` e catch-all de borda respondem
200 para qualquer caminho (medido: 5 de 5 verificações ao vivo eram página genérica).

| veredito | significado |
|---|---|
| `existe` | `2xx` **e** o corpo casa o formato esperado (`/.git/HEAD` = `ref: refs/…`, `phpinfo` = `PHP Version`) |
| `indeterminado` | `2xx` sem o conteúdo esperado, ou caminho sem assinatura definida |
| `acesso_bloqueado` | `401`/`403` — o WAF diz "não vou te dizer", **nunca** existência |
| `pagina_padrao` | corpo idêntico ao caminho de controle (catch-all) |
| `ausente` / `redireciona` | `4xx` / `3xx` |

A evidência gravada é o trecho que casou a assinatura — e em arquivo de segredo só **o nome
da chave** (`DB_PASSWORD=<redigido>`); valor nunca entra no banco.

## Caminhos básicos/conhecidos (sondagem por status)

```bash
python3 -m asm scan --scope scope.json --set known_groups=diagnostico,admin
```

37 caminhos curados em 5 grupos — `exposicao` (`.env`, `.git/HEAD`, `web.config`…),
`diagnostico` (`/actuator/env`, `/trace.axd`, `/elmah.axd`, `/metrics`…), `admin`
(`/manager/html`, `/jenkins/`, `/wp-login.php`…), `api` (`/openapi.json`, `/graphql`…) e
`estado` (`/health`, `/version`). Cada item tem razão escrita no catálogo.

`200` **e** `401`/`403` contam como existente (401/403 = existe e protegido); `3xx` é
redirecionamento; `>=400` é ausente; resposta idêntica ao **caminho de controle** é
`known_soft_404`. Nenhuma tentativa de credencial, nenhum payload: só GET.

## Caminho de controle (soft-404): `200` não é "existe"

Antes de interpretar qualquer `200`, o passo `baseline` pede **um caminho que não existe** e
guarda status + hash do corpo:

- `200` no controle ⇒ `flag=soft_404` no host: ali `200` significa "responde";
- arquivo declarado com o **mesmo corpo** do controle não é contado como existente
  (`declared_soft_404`) — foi assim que 66 `agents.txt` "existentes" viraram catch-all;
- endpoint com o mesmo corpo vira tipo `catch_all` (não é aplicação).

## Superfície declarada pelo dono (robots, sitemap, security.txt…)

```bash
python3 -m asm scan --scope scope.json            # passo `published` roda no tier 1
# grupos: core (robots/sitemap/security.txt) | extended (openid/crossdomain) | emerging (agents/llms/ai)
```

Uma a dez requisições **por host**, uma vez por rodada — determinístico, ao contrário do
crawl (que é amostra). O caminho achado ganha `declared_by = robots|sitemap|openid`
(**procedência**, não tipo — o `endpoint_kind` continua medido, o que preserva a pergunta
*"quais caminhos declarados respondem 200?"*). Do arquivo guarda-se **hash + tamanho**, nunca
o conteúdo; do `security.txt`, só o **tipo** de contato. `security.txt` com `Expires` vencido
é achado (`security_txt_expirado`).

## Wayback: limite por host

`wayback_max_hosts` limita os **primeiros hosts únicos** aceitos na rodada; `0`
significa sem limite. Cada host aceito pode trazer vários caminhos. O coletor continua
lendo a resposta das fontes e registra `wayback_hosts_truncated` por domínio, contando
hosts únicos excedentes. A ordem depende da resposta das fontes, portanto a seleção
pode variar entre rodadas. Configure `wayback_max_urls=0` para não limitar também por
quantidade de caminhos. Os dados são históricos; falhas ou timeout das fontes tornam
a coleta parcial, mesmo quando o limite não é atingido.

Na varredura de redes, uma faixa CIDR representa todos os endereços nela contidos,
inclusive os extremos, que podem ser válidos quando a faixa é recorte de uma rede
maior. As subdivisões usadas na execução não excluem endereços adicionais. O uso de
memória cresce com a quantidade de endereços, portanto faixas muito grandes podem
exigir um limite explícito ou mais recursos; IPv6 não é varrido pelo passo nmap_sweep.

## nuclei: confirmação de tecnologia e exposição

```bash
python3 -m asm scan --scope scope.json --only endpoints,endpoint_http,nuclei   # modo tech
python3 -m asm scan --scope scope.json --only endpoints,endpoint_http,nuclei \
    --set nuclei_mode=findings                                                 # exposição
```

Alvo é **endpoint de aplicação/API** (`endpoint_kind`), medido por caminho. O passo cobre um
**lote** por rodada (`nuclei_max_targets`, raiz primeiro) e **retoma na seguinte** — 760
templates × centenas de endpoints seria ordem de centenas de milhares de requisições.

Invariantes de código: `-ni` (sem interactsh — OAST manda dado do alvo para terceiro) e
exclusão fixa de `intrusive,dos,fuzz,brute-force,headless,file,code` (tier 3). Versões
confirmadas entram no **mesmo** conjunto `tech` do httpx.
O relatório separa os resultados informativos dos de severidade maior. Nas novas
coletas, template, nome e severidade são armazenados juntos; em rodadas antigas,
quando havia vários achados por endpoint, essa associação pode não estar disponível.

## Tipo de caminho: aplicação, API, arquivo, erro, bloqueio

O crawl traz bundle JS, CSS e imagem como endpoint — correto no modelo de endereço, mas
contar isso como "aplicação" distorce o inventário (medido: 423 de 906 endpoints eram
estáticos). A classificação é **derivação** (`endpoint_kind`, regras versionadas), não fato
de coletor, e é recomputável sem recoletar:

```bash
python3 -m asm annotate --run 1 --only endpoint_kind
```

Precedência: borda (WAF respondeu) > content-type de máquina (API) > arquivo (content-type ou
extensão) > prefixo de caminho (`/api`, `/rest`, `/graphql`…) > erro (>= 400) > aplicação.
No relatório, só `aplicacao` e `api` contam como aplicação.

## Retomar uma rodada interrompida

```bash
python3 -m asm scan --resume 3
```

Continua a **mesma** rodada, medindo só os alvos pendentes — a unidade é a que cada etapa já
usa: **bloco** na varredura de porta, **endpoint** no nuclei, **semente** no crawl. Nada de
rodada nova, nada de refazer o que já tem resultado. O escopo vem do **snapshot** da rodada
(se alguém editou o arquivo no meio, a retomada não muda o alvo). Etapa sem marcador de
cobertura re-executa inteira — seguro, só desperdiça.

Combinado com a persistência incremental: etapa morta às 3h deixa o que coletou, e a retomada
pega o resto.

## Perfis de velocidade

```bash
python3 -m asm scan --scope scope.json --set speed_profile=gentle    # cortês
python3 -m asm scan --scope scope.json --set speed_profile=long      # a noite inteira
```

`normal` (default, não opina) · `gentle` (taxa baixa global **e por host**, mais retries) ·
`aggressive` · `long` (taxas de `gentle` + orçamento **por trabalho**: 12 h/etapa, lote maior).

O perfil é gravado na rodada e o **audit só compara histórico do mesmo perfil** — senão a
diferença de rendimento seria perfil, não medição. Chave explícita no `config.json` sempre
vence o perfil. O limite que protege a nós mesmos é o **por host** (`-hrl`): o risco de
bloqueio escala com requisições por host, não com o total.

## Ver a rodada andando

Cada passo longo emite heartbeat na tela (`progress_interval_s`, padrão 30 s):

```
14:03:58 INFO    httpx: 142 linha(s) recebida(s) em 90s
```

A saída é lida em fluxo (o dado gravado é idêntico: mesmo arquivo de evidência, mesmo
sha256). Para acompanhar de outro terminal:

```bash
python3 -u -m asm scan --scope scope.json 2>&1 | tee rodada.log
tail -f rodada.log          # em outra janela
```

Se o passo estourar o orçamento, a **saída parcial é aproveitada** e o `asm audit` marca a
etapa — corte visível, nunca silêncio.

## Zerar o banco (arquivando)

```bash
python3 -m asm reset                 # só mostra o plano
python3 -m asm reset --yes --reason "modelo em camadas"
```

Zera **arquivando**: `data/asm-prev-<timestamp>.sqlite3`, evidência em `data/runs-prev-<ts>/`
e manifesto JSON (quando, por quê, quantas rodadas/observações, versão). Nada é apagado —
o histórico antigo mediu regras antigas, então ele não serve de baseline, mas continua
auditável. Use quando o modelo de dado ou a semântica da medição mudar.

## Endereçamento em camadas: onde cada fato mora

A chave de um ativo diz **qual degrau foi endereçado** — e tecnologia em um degrau não diz
nada sobre o próximo:

```
ip:1.2.3.4                       endereço de rede
service:1.2.3.4:443/tcp          porta num IP
host:www.x.com                   nome
service:www.x.com:22/tcp         serviço num nome (ssh/ftp: sem caminho)
endpoint:www.x.com/api/v1        caminho num nome
endpoint:www.x.com:8443/api/v1   caminho num nome:porta
```

`/` pode ser IIS, `/api` Tomcat e `/portal` SharePoint **no mesmo nome** — então o relatório
tem a seção *Aplicações por endpoint* com a visão "host com mais de uma aplicação", e o fato
é diffável por caminho como qualquer outro. O caminho nasce do que a aplicação **publica**
(`robots.txt`, `sitemap.xml`, links, e opcionalmente JS/XHR/formulários no modo `crawl`);
nunca de fuzzing cego. Nunca é preenchido formulário (`-aff`): escrever no alvo é tier 3.

## A rodada diz se ela mesma é confiável

```bash
python3 -m asm audit                 # última rodada com dado
python3 -m asm audit --run 16        # uma rodada específica
python3 -m asm audit --all           # veredito de todo o histórico
```

O veredito (`ok | suspeita | colapsada`) compara o aproveitamento de cada etapa com o
**máximo já medido por aquela etapa neste escopo** e vigia a fração de **DNS inconclusivo**:
resolver que não responde é falha de medição, porque nome desativado responde NXDOMAIN —
que é resposta. Cada coletor declara o que espera de si (`yield_expectation`), então etapa
de descoberta (que rende pouco por natureza) não é reprovada por isso.

O veredito fica gravado na rodada (`measurement_verdict`), aparece na coluna `medição` do
`asm runs` e no cabeçalho do relatório. Rodada `colapsada` **não** deve ser lida como
retrato da superfície: reexecute a coleta.

## Escopo: faixa com procedência obrigatória

```json
"cidrs": [
  {"range": "203.0.113.0/24", "authorized_by": "ROE 2026-001, item 2"}
]
```

Faixa **sem** `authorized_by` não é varrida: o preflight aborta antes de coletar. Isso é
deliberado — registro SPF lista **terceiros** que enviam e-mail em nome do domínio, e uma
faixa derivada de SPF/ASN/PTR já esteve prestes a virar alvo de varredura. Dado derivado
entra como inventário, nunca como escopo.

A varredura de porta cobre duas camadas (`ip_scan_mode`): **observed** (IP que tem nome) e
**declared** (todo o espaço autorizado, em blocos /24 com portas de descoberta `80,443`).
A cobertura fica registrada por rodada e é **incremental**: bloco coberto dentro de
`ip_scan_block_reuse_days` é pulado, então uma rodada interrompida continua de onde parou e
o espaço grande rotaciona em vez de repetir tudo.

## Coletar em outra rede e trazer para cá

Quando o caminho de rede do analista não é o ideal (DNS instável, egress mediado, WAF que
estranha o IP), colete **onde a rede é confiável** (rede corporativa) e importe a rodada:

```bash
# --- na rede corporativa ---
tar -xzf auto-asm-<sha>.tar.gz && cd auto-asm-<sha>
python -m asm init && cp scope.example.json scope.json   # preencha domains/cidrs/authorization_ref
python -m asm scan --scope scope.json                    # gera a rodada N
python -m asm export --run N --out rodada-N.sqlite3
mkdir pacote && cp rodada-N.sqlite3 pacote/ && cp -r data/runs/run-000N pacote/
tar -czf rodada-N.tar.gz pacote

# --- aqui ---
tar -xzf rodada-N.tar.gz -C /tmp && tar -xzf /tmp/rodada-N.tar.gz -C /tmp 2>/dev/null || true
python -m asm import /tmp/pacote/rodada-N.sqlite3 --evidence-dir /tmp/pacote/run-000N
python -m asm annotate --run <novo_id> && python -m asm report --run <novo_id>
```

O import é **idempotente** (mesmo arquivo não vira rodada duplicada), preserva a
proveniência (argv, versão, duração, sha256 do output bruto) e copia a evidência para
`data/runs/run-<novo_id>/`. O escopo e a autorização da rodada viajam no pacote.

## Próximos passos

1. **Tier 1:** `httpx` (status/título/tech/TLS) + `tlsx` (certificados: emissor,
   validade, SANs) + `gowitness` (screenshot para triagem visual). Alerta de
   certificado expirando é achado de alto valor e baixo custo.
2. **Tier 2:** `nmap_sweep`/`nmap` sobre o espaço **do escopo** (com rate limit), `nuclei` com
   `-severity` e templates não intrusivos; correlação `serviço → CPE → CVE` marcando
   CVE de banner como *indício*, não achado.
3. **Inventário:** marcar cada ativo como `in_cmdb`/`owner`/`crit`/`env` e produzir a
   lista de **ativos órfãos** (shadow IT) — em empresa grande, é o achado de maior valor.
4. **LLM (com trava):** expor as views acima via servidor **MCP read-only**; o modelo
   emite *planos* contra um registro tipado de ações validadas por schema, com
   aprovação humana por tier. Nunca shell livre, e o conteúdo coletado
   (banner/TXT/título) tratado como dado não confiável — prompt injection vindo do
   alvo é risco real.

## Aspectos legais e de governança

* Ativo que não é seu **não** pode ser escaneado, mesmo que resolva por um subdomínio
  seu (CDN, SaaS, hospedagem de terceiro). Daí a regra de IP só por CIDR explícito.
* Acesso não autorizado (mesmo tentativa) tem repercussão penal; por isso o tier 3
  (credenciais/exploração) está **fora** do escopo do projeto.
* Respeite os termos dos provedores de nuvem e as políticas internas de teste de
  intrusão; registre `authorization_ref` em cada rodada (o relatório carrega esse
  campo no cabeçalho).
* `data/`, `reports/` e os `.sqlite3` contêm achados e possíveis dados pessoais de
  terceiros (banners, TXT, respostas HTTP): não versionar, com retenção e acesso
  definidos.

## Testes

```bash
python -m unittest discover -s tests -t . -v
```

81 testes, todos offline: canonicalização de identidade, modelo SCD2 multivalorado,
fato coletado vs derivação recomputável (migração 0004), regras de atribuição de serviço/SO
(incluindo falso positivo por substring em nome curto),
higiene de SQL (guarda contra JOIN por auto-comparação que já causou produto cartesiano),
detecção e filtro de wildcard, gate de saúde de DNS (incluindo o aborto da rodada), parsers
de JSONL reais do `subfinder`/`dnsx`/`httpx`/`tlsx`, configuração de resolver,
classificação de provedor/ASN, isolamento entre escopos no mesmo banco e um **ponta a ponta
com ferramentas falsas** que exercita duas rodadas, exclusão de escopo, wildcard, diff,
HTTP/TLS, descoberta por SAN resolvida na mesma rodada, relatório e export.

## Licença

Distribuído sob a licença **MIT** — ver [LICENSE](LICENSE).
