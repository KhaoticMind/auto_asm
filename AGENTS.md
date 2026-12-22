# AGENTS.md — visão geral do projeto `auto_asm`

> **Guia para agentes e contribuidores.** Este arquivo é a visão geral **pública**:
> objetivo, arquitetura, modelo de dados, invariantes, guardrails, como rodar e
> como estender. `README.md` é a documentação para o usuário final.
>
> **O histórico de desenvolvimento é local e não é versionado:** decisões
> detalhadas (D1-D86), lições aprendidas em rodadas reais, rodadas executadas,
> achados, pendências e o log de sessões vivem em **`DEVLOG.md`** — arquivo do
> `.gitignore` (a memória de trabalho não é publicada). As referências neste
> arquivo a §5, §6, §8, §9, §10, §12 e a decisões `D##` apontam para o
> `DEVLOG.md`.
>
> Ao final de cada sessão de trabalho neste diretório, atualize o `DEVLOG.md`
> (seções **2 (estado)**, **8 (rodadas)**, **10 (pendências)** e **12 (log)**) e
> este arquivo quando a arquitetura, os invariantes ou o modo de uso mudarem.
> Rode a suíte de testes antes de encerrar.

## Estado (resumo)

Tiers 0–2 implementados e validados em rodadas reais: descoberta passiva
(subfinder, wayback), DNS com gate de saúde, HTTP/TLS, fingerprint de dois
motores, crawl com **fila justa por aplicação**, caminhos conhecidos verificados
por assinatura de conteúdo, varredura de portas por blocos com gate de TCP,
PTR/DNSSEC, nuclei dirigido por workflow e relatório + diff auditáveis.
Suíte offline: **405 testes** verdes (a API do app web roda no venv; no python do
sistema, 6 pulam com aviso). Estado detalhado, números do banco e
pendências: `DEVLOG.md` (§0-bis, §2, §10).

---
## 1. Objetivo

### 1.1 Contexto
Usuário: analista de segurança da informação. **O objetivo do projeto é a
ferramenta**: um ASM autocontido que permite fazer descoberta E **monitorar a superfície
externa de forma contínua** — o primeiro *deployment* real é contexto de validação,
não o objetivo (D84). Forma confirmada pelo usuário: rodadas
recorrentes coletando do **mesmo vantage**, com **alertas de mudança** (digest
acionável), e um **LLM em cima dessa sumarização** produzindo o **report executivo** do
que mudou. Requisitos do usuário:

- ferramenta **autocontida**, executada por linha de comando;
- banco **SQLite**, com dados persistidos e correlacionados;
- executar ferramentas open-source **em ordem**, enriquecendo informações de forma
  incremental;
- poder rodar várias vezes e **comparar rodadas** ("como o ambiente mudou");
- receber **domínio** e faixa de IP como parâmetros;
- um **LLM** em cima da sumarização de mudanças gera o **report executivo** (a ideia
  original de "o LLM decide rodar mais programas" segue adiada — D84).

### 1.2 O que a ferramenta é / não é
**É:** orquestrador de coleta com modelo de dados auditável. Cada fato tem proveniência
(ferramenta, versão, `argv` exato, hash do input e do output bruto), presença registrada
por rodada e histórico de vigência (SCD2).

**Não é (por padrão):** portscan, fingerprint de tecnologia, scanner de CVE ou de credenciais — isso é tier 2/3. O software **modela** tiers 0–3 (cada coletor declara seu tier; `asm/policy.py` + `tier_max` no escopo + `--allow-unauthorized` controlam o que roda), mas **não habilita tier 3 por padrão** (D8). O tier máximo é declarado no escopo e o executor **recusa** qualquer passo acima dele.

### 1.3 Critérios de sucesso (na ordem em que o usuário os valoriza)
1. **Nunca produzir falso positivo silencioso** (ex.: 25 mil "sem DNS" por resolver
   quebrado — aconteceu, §6.1).
2. Diff entre rodadas **acionável**: separar mudança real de ruído de fonte passiva.
3. Rastreabilidade: qualquer número do relatório deve ser reconferível por SQL.
4. Rodar em ambiente corporativo isolado (sem internet para `pip`, sem egress DNS livre).

---

## 2. Arquitetura

### 2.1 Passos implementados

Ordem real de execução (`asm/collectors/__init__.py` é a ordem; `asm scan --dry-run` mostra o plano):

| # | passo | ferramenta | tier | o que faz / observação |
|---|---|---|---|---|
| 0 | `dns_health` | dnsx | 1 | **gate**: prova o caminho de DNS e aborta a rodada se estiver quebrado (§6.1) |
| 1 | `subfinder` | subfinder | 0 | enumeração passiva; todas as fontes solicitadas por default (D58 atualizada) |
| 1b | `wayback` | gau | 0 | URLs **históricas** (Web Archive/Common Crawl): nome novo é resolvido pelo `dnsx` na MESMA rodada; caminho entra como `historico=sim` — D78 |
| 2 | `wildcard_dns` | dnsx | 1 | detector de wildcard por rótulos aleatórios |
| 3 | `dnsx` | dnsx | 1 | A/AAAA/CNAME/NS/MX/TXT/SOA/CAA + `has_internal_ips`; `dns_verify` separa NXDOMAIN de silêncio |
| 4 | `httpx` | httpx | 1 | fatos de HTTP por **host** (status, título, `-td`, servidor, headers por allowlist) |
| 5 | `ua_gate` | httpx | 1 | **gate de identidade**: o 403 é do cliente ou do alvo? (fase 1 liveness TCP por socket, fase 2 UA de navegador) — D62/D65/D66 |
| 6 | `tlsx` | tlsx | 1 | certificado (emissor, validade, SAN) + descoberta por SAN |
| 7 | `endpoints` | katana | 1 | enumeração de **caminho** (`published`/`crawl`/`off`); profundidade 1 (D50); fila **justa por aplicação** (D86): uma invocação por semente `(host,porta)` com orçamento repartido |
| 8 | `baseline` | httpx | 1 | **caminho de controle** por host (hash do corpo) — `200` não é "existe" (D51) |
| 9 | `published` | httpx | 1 | superfície **declarada** pelo dono (robots/sitemap/security.txt/openid/agents) — D41 |
| 10 | `known_paths` | httpx | 1 | **triagem** de 37 caminhos curados (`known@v1`); 401/403 = `acesso_bloqueado`, sem controle = indeterminado — D52 |
| 11 | `known_verify` | httpx | 1 | **afirma** por **assinatura de conteúdo** (`knownsig@v1`) — D61/D63 |
| 12 | `endpoint_http` | httpx | 1 | caracterização por URL (camada `endpoint:`) |
| 13 | `whatweb` | whatweb | 1 | segundo motor de fingerprint (`tech_whatweb`, 1 req/alvo) — D54/D55 |
| 14 | `nmap_sweep` | nmap | 2 | **varredura de portas por BLOCO** (`/27`, `-sT -T3`, `--reason`, retomável, `ports@v1`) — D67/D68 |
| 15 | `ptr_lookup` | dnsx | 1 | DNS reverso (`observed`/`declared`) com **ida e volta** e promoção como política — D72-D75 |
| 16 | `ptr_axfr` | dnsx | 1 | transferência de zona **opt-in**; recusa registrada como fato — D74 |
| 16b | `dnssec_walk` | dig | 1 | DNSSEC: a zona é **enumerável**? classifica `sem_dnssec`/`nsec3`/`black_lies`/`nsec` e anda a corrente NSEC quando possível — D79 |
| 17 | `nuclei` | nuclei | 2 | **confirmação dirigida** por workflow do produto (`product`) ou por tags de exposição (`findings`) — D56/D77 |
| 18 | `nmap` | nmap | 2 | serviço/versão (`-sT -sV --version-light`) **só nas portas abertas**, com fila de identificação pendente |
| — | `annotate`/`audit`/`diff`/`report`/`export` | — | — | derivação, veredito da medição, comparação, relatório (view), banco autocontido |
| — | `gowitness` (screenshot) | gowitness | 1 | 🟡 instalado (v3.2.2 + chromium); **coletor não escrito** |

Após a fila linear, o pipeline roda a **fase de fechamento do ciclo de descoberta**
(D85): `dnsx_close` resolve os nomes sugeridos por fontes tardias (SAN, NSEC walk,
promoção de PTR, host alcançado pelo crawl) e `httpx_close`/`tlsx_close` os
caracterizam, em laço limitado (`discovery_close_rounds`, default 2). O excedente é
contado (`discovery_close_pendentes`), nunca sumido.

No meio da fila, hooks de **carry-over** (`asm/carryover.py`): antes do `dnsx`,
semeia hosts já resolvidos em rodadas medidas anteriores que a fonte passiva
não trouxe nesta rodada; antes do `endpoint_http`, semeia caminhos vivos
(`aplicacao`/`api`/`metadado`/`bloqueio`, sem `historico=sim`/catch_all/chunk)
dos hosts vivos da rodada; antes do `ptr_lookup`, re-consulta IPs que já
tiveram reverso (só em modo `observed`, CIDR explícito); antes do `nmap`,
re-sonda `(ip, porta)` abertos em rodadas anteriores (só com gate de TCP
aprovado). Tudo é **re-medido** com procedência `source=carryover:run-N` (a
memória nunca copia fato vivo); aposentadoria em dias
(`carryover_max_dead_days`, default 30) exige medição negativa posterior —
contadores `carryover_*` no relatório.

### 2.2 Mapa de módulos (~5.500 linhas, `asm/` + `tests/`)
| Arquivo | Papel | Observação para quem for mexer |
|---|---|---|
| `asm/keys.py` | canonicalização do `entity_key` | identidade estável; base do diff sem ruído |
| `asm/scope.py` | escopo, autorização, CIDRs, exclusões | `Scope.from_file`, `filter_hosts/ips` |
| `asm/policy.py` | tiers por ferramenta + guarda de alvos | tier é propriedade da **ferramenta** |
| `asm/runner.py` | execução de subprocesso + proveniência | **único** lugar que chama `subprocess` |
| `asm/store.py` | entidades, `run_observations`, SCD2 | coração do modelo; ver §4 |
| `asm/normalize.py` | flags, exclusões, wildcard, `no_dns` | roda **depois** do DNS |
| `asm/providers.py` | classificação de provedor/ASN (tabelas offline) | ordem de precedência documentada |
| `asm/annotate.py` | derivação de provedor/ASN sobre o banco | **não** executa ferramenta: só lê observações |
| `asm/fetchdata.py` | download das listas de faixas e da base de ASN | `asm fetch-ranges` |
| `asm/fingerprints.py` | regras de atribuição de serviço/SO (versionadas) | é **lógica**, não dado: fica em código, com `RULES_VERSION` |
| `asm/ports.py` | portas sensíveis (prioridade de análise) | derivado no relatório, não depende de quem marcou |
| `asm/portcatalog.py` | catálogo de portas `ports@v1` (core/moderno/ampliado) | **política versionada**: `/etc/services` varia por máquina e `--top-ports` muda entre versões (D69) |
| `asm/collectors/nmap_sweep.py` | varredura de portas por bloco | bloco `/27` = unidade de retomada e **limite de perda** (XML não sobrevive a truncamento); `filtered` = indeterminado |
| `asm/collectors/ua_gate.py` | gate de identidade | fase 1 = liveness TCP (socket), fase 2 = UA de navegador declarado; `ua_gate_tech` é a tecnologia **atrás** do filtro |
| `asm/collectors/known_verify.py` | confirmação por assinatura de conteúdo | `SIGNATURES`/`_FLAGS`: todo padrão tem de COMPILAR (há teste que compila as 37 — D63) |
| `asm/collectors/whatweb.py` | segundo motor de fingerprint | vocabulário separado (`tech_whatweb`); plugin de HEADER não é tecnologia |
| `asm/collectors/ptr_lookup.py` | DNS reverso | PTR é **afirmação do dono do IP**: relação só com ida e volta; promoção é política (D72) |
| `asm/collectors/wayback.py` | URLs históricas (Web Archive/Common Crawl) | **passivo** (tier 0) e roda antes do `dnsx`: nome achado no arquivo é resolvido na mesma rodada; caminho vem marcado `historico=sim` (não é medição) |
| `asm/collectors/dnssec_walk.py` | DNSSEC: zona enumerável? | `+norecurse` contra o autoritativo (o recursivo esconde o NSEC); `black_lies` é defesa anti-walk, não falha |
| `asm/collectors/ptr_axfr.py` | transferência de zona | opt-in; alvo é zona derivada (`derived_targets`), não alvo de coleta |
| `asm/collectors/httpx.py` | fatos de HTTP | só host **resolvido**; não grava medição volátil |
| `asm/collectors/tlsx.py` | fatos de TLS/certificado + descoberta por SAN | cuidado: `tlsx` não aceita `-san` junto de outros probes |
| `asm/health.py` | gate de saúde de DNS | aborta a rodada se o caminho estiver quebrado |
| `asm/collectors/` | coletores declarativos | `base.py` tem o template method |
| `asm/webapp/` | app web do analista (API JSON + UI estática — telas: visão geral, ativos, IPs, achados, mudanças, histórico global) | **camada opcional (D87)**: Flask num venv local (`.venv` + `requirements-serve.txt`); conexão `mode=ro`; MESMAS queries do relatório; `asm serve` re-executa no venv. `/api/historico` (D88 Entrega 3) consolida TODAS as rodadas medidas por tipo/estado da última medição |
| `asm/pipeline.py` | orquestra a rodada | semente do escopo, gate, passos, `close_absent`; hooks de carry-over antes de `dnsx`/`endpoint_http` |
| `asm/carryover.py` | memória de candidatos entre rodadas | view pura: semeia hosts/caminhos/IPs com reverso e serviços abertos de rodadas anteriores para **re-medição** (`source=carryover:run-N`); aposentadoria em dias + medição negativa; nunca copia fato vivo |
| `asm/diff.py` | diff entre rodadas | por **conjunto**, não valor-a-valor |
| `asm/digest.py` | digest prático do par de rodadas | view pura: classifica o diff em classes acionáveis (superfície nova/perdida, rotação, postura, TLS, stack, superfície medida); classe exige **medição nos dois lados**; ruído contado à parte, nunca escondido |
| `asm/report.py` | relatório Markdown | **view pura do banco** (§6.6) |
| `asm/export.py` | SQLite autocontido por rodada | usa `ATTACH` + `CREATE TABLE AS` |
| `asm/cli.py` | argparse | strings de usuário em pt-BR |
| `asm/migrations/*.sql` | schema versionado | `0001_init`, `0002_run_scope_snapshot` |


### Princípios de desenho (destilados das decisões D1-D86 — histórico completo: DEVLOG §5)

1. **Nunca falso positivo/negativo silencioso.** Gates independentes provam o
   caminho antes de julgar ausência (DNS, TCP, identidade); controles provam o
   negativo (soft-404, liveness); "não medido" ≠ "não existe" — o que não foi
   medido é contado e reportado, nunca suposto.
2. **Proveniência completa:** cada fato carrega ferramenta, versão, argv e
   hashes de input/output; `collect` é imutável, `derive` é substituível.
3. **Nenhum teto silencioso:** limite de investigação é decisão explícita do
   operador (0 = sem teto); excedente é sempre contado (`*_truncated`).
4. **A política é parte da medição:** perfil de velocidade, modos e catálogos
   entram na identidade da rodada — comparar rodadas com políticas diferentes é
   falso negativo, não queda de rendimento.
5. **Relatório é view do banco:** todo número do relatório é reconferível por
   SQL; nada de número escrito à mão.
6. **Testes nunca tocam a rede:** sandbox com ferramentas falsas; comportamento
   novo ganha teste offline — de preferência um que falha antes do fix.
7. **Tier e autorização:** agressividade é declarada no escopo (ROE); a CLI só
   consegue reduzir; tier 3 nunca é habilitado por padrão.

---
## 3. Como rodar

```bash
scripts/install-tools.sh --check                     # o que falta instalar (idempotente)
scripts/install-tools.sh --offline /mnt/usb          # ambiente isolado: nada é baixado
python -m asm init                                  # banco + migrations + exemplos
python -m asm tools                                 # ferramentas, tier e versão
python -m asm scan --scope scope.json --dry-run     # mostra o plano sem executar
python -m asm scan --scope scope.json --report      # rodada real + relatório
python -m asm annotate --all                        # provedor/ASN de rodadas JÁ coletadas
python -m asm fetch-ranges                          # baixa faixas (AWS/GCP/CF/Azure) + ASN
python -m asm runs
python -m asm diff --from 6 --to 7                  # comparação entre rodadas
python -m asm show api.exemplo.com.br              # ativo: atual + histórico encerrado
python -m asm sql "SELECT ..."                      # consulta read-only (uma instrução)
python3 -m asm serve                                # app web do analista (view read-only)
python -m asm export --run 7 --out rodada-7.sqlite3 # banco autocontido da rodada
python -m asm import pacote.sqlite3 --evidence-dir pasta/  # traz rodada coletada em outra rede
python -m asm report --run 7 --from 6 --out r7.md
python -m asm suppress add 'padrão.*' --reason 'risco aceito'
```

Flags úteis: `--only a,b` / `--skip c` (seleção de passos), `--max-tier 0..3` (só reduz),
`--allow-unauthorized` (só laboratório), `--skip-dns-health` (não recomendado),
`-v`/`-q`, `--json` (antes ou depois do subcomando).

**App web (`asm serve`) é camada opcional (D87):** o núcleo não tem dependências
externas; a interface usa o Flask de um **venv local** no projeto:
`python3 -m venv .venv && .venv/bin/pip install -r requirements-serve.txt`. O comando
re-executa sozinho no interpreter do `.venv` quando o python atual não tem o Flask e,
sem venv, explica a instalação — scan/relatório/diff/export funcionam normalmente.
A UI é view **somente-leitura** (`mode=ro`) do banco, bind `127.0.0.1` por default.

**Configuração relevante** (`config.json`, ver `config.example.json`):
- `dnsx_resolvers`: **vazio = usa `/etc/resolv.conf`** (decisão §5, lição §6.1).
  Em rede corporativa, o egress para 1.1.1.1/8.8.8.8 costuma ser bloqueado.
- `dns_control_names`: nomes que **obrigatoriamente** resolvem; usados só pelo gate.
  Não são alvos de coleta. Hoje: `one.one.one.one`, `dns.google`.
- `dnsx_retry` / `dnsx_timeout_s` / `dnsx_threads` / `dnsx_rate_limit`: ajuste de custo.
  Valores conservadores para resolver corporativo: `retry=1`, `timeout=3`,
  `threads=150`, `rate_limit=150` (deliberadamente modestos).
- `subfinder_exclude_sources`: cura ruído de fonte (§6.2).
- `wildcard_keep_sourced` (default `true`): host com evidência independente não é
  descartado por apenas bater com o IP do wildcard.
- `dnsx_cdn` (default `true`): `dnsx -cdn` usa base **embutida no binário** (sem rede) e
  alimenta a classificação de provedor.
- `provider_ranges_dir` (default `data/provider_ranges`): faixas por provedor + base de ASN.
- `asn_db` (default: primeiro `asn.tsv[.gz]` do diretório acima): base `iptoasn`.
- **`wayback`** (tier 0, passivo): `wayback_enabled` (True), `wayback_providers`
  (`wayback,commoncrawl,otx,urlscan` — disponibilidade depende da fonte), `wayback_include_paths` (True;
  caminhos entram marcados `historico=sim`), `wayback_max_urls` (**0 = sem teto**, D49),
  `wayback_threads` (2), `wayback_timeout_s` (45), `wayback_step_timeout_s` (3600).
- **`dnssec_walk`** (tier 1): `dnssec_walk_enabled` (True), `dnssec_walk_max_steps` (0 =
  sem teto da corrente NSEC), `dnssec_walk_timeout_s` (15 por consulta) e
  `dnssec_walk_step_timeout_s` (3600 por zona).
  Precisa de `dig` no PATH; sem ele a zona fica `indeterminado` (nunca `sem_dnssec`).
- `nuclei_mode`: `product` (workflow do produto detectado) | `findings` (exposição/misconfig/TLS/takeover) | `off`; `nuclei_tags`, `nuclei_findings_tags`, `nuclei_findings_severity` (default **`critical,high,medium,low,info`** — sem `info` o resultado é “0 achados” que parece ambiente limpo), `nuclei_max_targets` (lote por rodada), `nuclei_reuse_days` (janela de reuso, **por política** — D77), `nuclei_rate_limit`, `nuclei_concurrency`, `nuclei_step_timeout_s`.
- `published_groups`: `core,extended,emerging` (catálogo de arquivos declarados, `published@v1`),
  `published_rate_limit` (30), `published_threads` (10), `published_retries` (2),
  `published_max_bytes` (0 = sem teto), `published_fetch_sitemaps` (busca gzip/índice;
  `published_max_sitemap_fetches`=0 significa sem teto).
- **Nenhum teto é default (D49)**: `endpoint_max_hosts`, `endpoint_http_max`, `nuclei_max_targets`, `published_max_sitemap_fetches`, `dns_verify_max`, `nmap_sweep_max_blocks`/`nmap_sweep_max_addresses` e `ptr_lookup_max_blocks`/`ptr_lookup_max_addresses` = **0 = sem teto**. O excedente é sempre **contado** (`*_truncated`), nunca sumido.
- **Carry-over entre rodadas** (D88, Entregas 1+2): `carryover_enabled` (True), `carryover_max_dead_days` (30 — janela em **dias**, não rodadas), `carryover_layers` (`hosts,endpoints,ips,services`). Semeia candidatos de rodadas medidas anteriores para **re-medição** (`source=carryover:run-N`); aposentadoria exige vida além da janela + medição negativa posterior; contadores `carryover_*` no relatório. `ips` só em `ptr_lookup_mode=observed` (CIDR explícito); `services` re-sonda `(ip, porta)` abertos antes no `nmap`, só com gate de TCP aprovado.
- `subfinder_all` (True), `subfinder_sources`/`subfinder_exclude_sources` (vazios), `subfinder_provider_config` (vazio = default do subfinder).
- `whatweb_enabled` (True), `whatweb_aggression` (1 = 1 requisição/alvo), `whatweb_max` (0 = sem teto), `whatweb_threads` (10).
- `nuclei_mode` (`product` | `findings` | `off`), `nuclei_templates_dir` (vazio = `~/nuclei-templates`).
- `known_paths_enabled` (True), `known_groups` (`exposicao,diagnostico,admin,api,estado`).
- `baseline_enabled` (True), `baseline_path` (`/.asm-baseline-7f3a9c-nao-existe`, registrado na rodada).
- `endpoint_http_max` (0 = sem teto; teto da caracterização por caminho se você definir), `endpoint_http_rate_limit` (20), `endpoint_http_threads` (10), `endpoint_http_timeout_s` (12), `endpoint_http_retries` (2), `endpoint_edge_max_bytes` (4096: resposta curta de bloqueio é tratada como página de borda, com evidência).
- `endpoint_discovery_mode`: `published` (robots/sitemap + crawl raso) | `crawl` (+JavaScript/XHR/formulários, padrão) | `off`; `endpoint_depth` (0 = sem teto prático), `endpoint_max_hosts` (0 = sem teto), `endpoint_rate_limit` (15), `endpoint_concurrency` (5). **`-aff` (preencher formulário) nunca é usado: escrever no alvo é tier 3.**
- `endpoint_queue_mode` (D86): `fair` (padrão — uma invocação do katana por aplicação,
  orçamento repartido) | `sequential` (comportamento antigo: uma invocação com todas as
  sementes).
- `audit_window` (10), `audit_min_inputs` (20: entrada pequena não é julgada),
  `audit_collapse_factor` (0.35 × máximo histórico), `audit_suspect_factor` (0.7),
  `audit_hard_floor` (0.05 sem histórico), `audit_max_inconclusive` (0.25 de `no_answer`).
- **Varredura de portas**: `nmap_sweep_enabled`, `nmap_sweep_block_prefix` (27 = 32 IPs),
  `nmap_sweep_ports` (`core,moderno` — política do operador, §10.3/19; `full` continua
  disponível como escolha explícita), `nmap_sweep_timing` (`-T3`), `nmap_sweep_min_parallelism`
  (50), `nmap_sweep_max_retries` (3), `nmap_sweep_max_rate` (0), `nmap_sweep_host_timeout_s`
  (300), `nmap_sweep_max_blocks` (0 = sem teto), `nmap_sweep_block_reuse_days` (0),
  `nmap_sweep_max_addresses` (0 = sem teto), `nmap_sweep_gate_every_blocks` (25 = revalida o
  gate de TCP a cada 25 blocos e PARA se o caminho cair — D82; 0 = só no início).
  Catálogo `ports@v1` em `asm/portcatalog.py`.
- **Gate de TCP** por socket: `tcp_gate_enabled` (True), `tcp_gate_timeout_s` (5),
  `port_scan_control` (**obrigatório para tier 2 ser confiável**).
- `tls_ports`: portas de TLS testadas em todo host com A/AAAA (padrão `443`).
- `vantage_label`: rótulo de **onde a coleta saiu** (`vps-sa-east-1`, `lab-vm`…). Default =
  hostname. Aparece no cabeçalho do relatório e no `asm runs`; o diff avisa se mudar.
- ~~`naabu_*`~~ e ~~`ip_scan_*`~~ (removidos com o naabu — D71): hoje a varredura é `nmap_sweep_*`.
- `port_scan_control` (**obrigatório para tier 2 ser confiável**): lista
  `ip:porta` de serviço comprovadamente aberto **dentro do escopo**, ex.
  `["203.0.113.28:443"]`. Sem isso o gate de TCP avisa que não verificou (§6.24).
- `nmap_scan_type` (`T`=CONNECT, obrigatório em WSL/NAT), `nmap_service_detection`,
  `nmap_version_light`, `nmap_max_services`, `nmap_host_timeout_s`, `nmap_timeout_s`.
- `http_threads` / `http_rate_limit` / `http_timeout_s` / `http_retries`: custo da sondagem HTTP.
  Valores típicos de rede corporativa: `50/100/10/1`. `http_tls_grab=false` (TLS é do tlsx, evita duplicar).
- `tls_threads` / `tls_timeout_s` / `tls_retry`: **15/15/5**. Com 100/5/1 metade dos hosts
  deu "falha de TLS" falsa (§6.18).
- `http_user_agent`: UA identificado. Default `auto-asm/<versão> (ASM interno autorizado)`.
  Avise o SOC antes da rodada com HTTP/TLS.

---

## 4. Modelo de dados e invariantes

### 4.1 As três afirmações centrais
1. **`run_observations`** é a verdade **por rodada**. Append-only, PK
   `(run_id, entity_key, attribute, value)`. Diz o que existia em cada rodada — e, por
   ausência, o que **não** existia.
2. **`attribute_history`** é o histórico de vigência (SCD2 lite). Cada linha é um span
   de presença **consecutiva** do mesmo valor para `(entidade, atributo)`:
   `valid_from_run` = passou a valer, `valid_to_run` = deixou de valer (`NULL` = vigente).
3. **`tool_runs`** é a proveniência: ferramenta, versão, `argv` JSON, contagem e hash dos
   alvos, exit code, duração, caminho e sha256 do output bruto, status.

"O que mudou na rodada N" = `valid_from_run = N` (nasceu) ou `valid_to_run = N` (morreu).

### 4.2 Identidade (`entity_key`)
`domain:<d>` · `host:<fqdn|ip>` · `ip:<ip canônico>` · `service:<ip>:<porta>/<proto>`.
`WWW.Exemplo.COM.`, `www.exemplo.com:443` e `*.www.exemplo.com` colapsam na mesma chave;
IDN vira punycode; IPv4-mapped e zona de IPv6 são normalizados.

### 4.3 Vocabulário de atributos
`a`, `aaaa`, `cname`, `ns`, `mx`, `txt`, `soa`, `caa`, `dns_status` (`NOERROR`/`no_answer`),
`parent_domain`, `source` (`subfinder:<fonte>` e `carryover:run-N` — memória de
candidatos re-medida, nunca fato copiado), `asn`/`asn_org`/`asn_country`, `cdn`,
`internal_ip`, `flag` (`no_dns`, `wildcard_dns_match`, `dns_bulk_no_answer`,
`apex_sem_dns`, `internal_ip`), `excluded` (motivo), `scope`, `role`, `dns_health`,
`dns_resolver`, `wildcard_detected`, `wildcard_ip`, `wildcard_cname`, `family`,
`provider`, `provider_method`, `provider_detail`, `provider_all`, `http_cookie` (só NOME),
`http_header` (só allowlist), `fingerprint_<dimensão>`, `fingerprint_<dimensão>_confidence`,
`fingerprint_evidence`, `fingerprint_rules`.

### 4.4 Invariantes — **NÃO QUEBRAR**
1. `run_observations` é append-only. Nunca `UPDATE`/`DELETE` em observação de rodada.
2. `attribute_history`: no máximo **um** valor vigente por `(entity_key, attribute)`
   (índice parcial `ux_attr_current`). `is_current=0` sempre acompanha `valid_to_run`.
3. **Exclusão é veredito por rodada**: `entities.exclusion_reason` é zerado no início de
   cada rodada (`Store.reset_exclusions`). Se persistisse, o ativo deixaria de ser
   coletado e apareceria como "desaparecido" (§6.3). O histórico fica nas observações
   `attribute = 'excluded'`.
4. **Nada é apagado:** fora de escopo, wildcard e supressão são **marcados**, com a
   evidência preservada.
5. **Todo subprocesso passa pelo `Runner`** — nunca `subprocess` em coletor. É lá que
   escopo, tier, timeout e proveniência são aplicados.
6. **Alvo fora do escopo nega o lote inteiro** (`policy.check_targets`).
7. Autorização e definição do escopo são **snapshot por rodada** (`runs.authorization_ref`,
   `runs.scope_snapshot_json`) — mudar a ROE depois não pode alterar relatório antigo.
8. `classify` só marca `no_dns` se **houve** coleta de DNS na rodada (§6.4).
9. Diff de atributo é **por conjunto** (`removidos=[...] adicionados=[...]`), nunca
   valor-a-valor (§6.5).
10. Relatório é **view do banco**: nunca escrever número no relatório que não venha de SQL.
11. **Enriquecimento é derivação, não coleta**: provedor/ASN saem de dados já persistidos,
    registram sempre o **método** (`provider_method`) e nunca dependem de API que possa
    falhar em silêncio. Rodada antiga se re-anota com `asm annotate --run N`.
12. Classificação **não distorce** a base: host excluído na rodada (wildcard/fora de
    escopo/suprimido) ou sem resolução fica **fora** da distribuição por provedor.
13. **Vigência (SCD2) é por `(entidade, atributo, VALOR)`** — atributos são multivalorados
    (`a`, `ns`, `tech`, `tls_san`). A chave antiga por `(entidade, atributo)` fechava o
    span do primeiro valor no mesmo run (§6.20). Quem encerra é `close_absent`.
14. **Seleção de alvo ancora em `run_observations`** (`Store.run_hosts`/`resolved_hosts`),
    nunca em `entities.last_seen_run`: a vida da entidade é estado derivado/mutável e já
    causou alvo de um escopo vazar para outro (§6.21).
15. **Não gravar medição volátil** como fato (`http_time`, timestamp de resposta): mudaria
    a cada rodada e poluiria o diff. Tempo relativo (dias para expirar) é derivado **na
    geração do relatório** a partir de fato estável (`tls_not_after`).
17. **JOIN sempre com aliases distintos** (`ON e.entity_key = o.entity_key`).
    Auto-comparação (`ON o.entity_key = o.entity_key`) é produto cartesiano silencioso e
    já entrou **duas vezes** (§6.16 e §6.25). Há teste estático: `tests/test_sql_hygiene.py`.
18. **nmap em WSL2/NAT exige `-sT` (CONNECT)**; o padrão dele como root é SYN, que **não
    retorna** nesse ambiente e faz tudo virar `filtered` (§6.23).
19. **Nada de tier 2 sem o gate de TCP provar o caminho** (`port_scan_control`), porque
    "tudo filtrado" costuma ser o MEU caminho, não o alvo (§6.24).
20. **`collect` é imutável; `derive` é substituível.** `origin` é deduzido de
    `tool_run_id` (`NULL` -> derive) na migração 0004. Re-rodar uma derivação chama
    `Store.replace_derived(run_id, derivation)` **antes** de gravar — senão valores
    antigos ficam vigentes junto com os novos (§6.28). `derivation` nomeia apenas
    derivações **recomputáveis** (`provider@v1`, `fingerprint@v1`).
21. **Agulha de nomenclatura casa por TOKEN, não substring** (§6.27).
23. **Registrar o VANTAGE de cada rodada** (`vantage_label`, default = hostname). ASM
    externo mede o que o atacante vê **da Internet**: rodar de dentro da rede corporativa dá
    outra coisa (DNS split-horizon, IP em allowlist de WAF, proxy de egress, rota interna) —
    é projeto separado. `build_report` **avisa** quando o diff cruza vantages diferentes,
    porque senão "mudou o ambiente" pode ser só "mudei de onde olho" (D25).
22. **Nada de credencial nem PII no banco**: de `Set-Cookie` grava-se **só o nome**; header
    entra por **allowlist explícita** (prefixo genérico tipo `x_` pega `x_user_email`); todo
    valor passa por `_sanitize_value` (query string de URL e string longa aleatória viram
    `<redigido>`). Testes garantem isso (§6.30).
16. **"Sem resposta ao handshake TLS" é inconclusivo**, não "certificado inválido"
    (WAF/F5 atrasa/bloqueia cliente não-navegador) — §6.18.

---

## 7. Guardrails (não afrouxar)

- `authorization_ref` obrigatório para tier ≥ 1; `--allow-unauthorized` só em laboratório.
- `tier_max` no escopo; a CLI só consegue **reduzir**.
- **IP só entra no escopo por CIDR explícito.** IP resolvido de host do escopo é
  registrado (elo nome→IP) mas **não** autoriza varredura de porta: CDN/SaaS compartilham
  IP com terceiros (e.g., AWS ELB, Azure App Service, Salesforce, SAP BTP — ficam fora
  da faixa declarada).
- Tier 3 não é habilitado por padrão (D8), mas o **software o modela**: cada coletor declara
  seu `tier`, `asm/policy.py` recusa se `tier_max` < tier do coletor, e `--allow-unauthorized`
  só funciona em laboratório. Adicionar um coletor tier 3 (ex.: brute-force, exploração) é
  arquiteturalmente possível — requer apenas `tier = 3` + ROE explícita no escopo.
- Base legal: ativo de terceiro não se escaneia nem "de leve"; no Brasil, acesso não
  autorizado (mesmo tentativa) tem repercussão penal. Registrar a ROE em toda rodada.
- LGPD/retenção: `data/`, `reports/` e os `.sqlite3` contêm achados e possíveis dados de
  terceiros — não versionar, acesso e retenção definidos.

---

## 11. Como estender

### 11.1 Adicionar um coletor
```python
# asm/collectors/httpx.py
class HttpxCollector(Collector):
    name = "httpx"; tool = "httpx"; tier = 1
    requires = ("subfinder",)          # dependência lógica (--only inclui automaticamente)
    description = "sondagem HTTP: status, título, tecnologias, TLS"

    def targets(self, ctx): return [r["label"] for r in
        ctx.store.entities_for_run(ctx.run_id, types=["host"])]
    def argv(self, ctx, input_path): return [ctx.runner.tool_path(self.tool), "-l",
        str(input_path), "-json", "-silent", "-nc", "-tech-detect", "-duc"]
    def parse(self, ctx, result, inputs):
        for obj in result.json_lines():
            host = obj["input"]; key = host_key(host)
            yield (key, "host", host, "http_status", str(obj.get("status_code")))
            for tech in obj.get("tech") or []:
                yield (key, "host", host, "tech", tech)
```
Registrar em `asm/collectors/__init__.py::all_collectors()` (a **ordem** da lista é a ordem
de execução). O `Runner` cuida de escopo, tier, timeout, proveniência e bruto em disco.
Nunca chamar `subprocess` no coletor.

### 11.2 Adicionar uma migration
Crie `asm/migrations/0003_<nome>.sql` (DDL **idempotente** — o `executescript` não é
transacional), atualize `SCHEMA_VERSION` em `asm/__init__.py` e rode `python -m asm init`.
`_check_schema` em `cli.py` impede consultar banco mais antigo que o código.

### 11.3 Testes (obrigatório para comportamento novo)
- unitário: `tests/test_keys.py`, `test_store.py`, `test_normalize.py`, `test_parsers.py`,
  `test_providers.py`,
  `test_config.py`
- ponta a ponta offline: `tests/test_e2e.py` com `Sandbox` (`tests/helpers.py`), que
  instala ferramentas falsas e controla fixtures por rodada
- ao mudar semântica, **prefira um teste que falhe antes do fix** (foi assim que §6.3–§6.9
  foram encontrados)

### 11.4 Checklist antes de commitar/encerrar
1. `python3 -m unittest discover -s tests -t .` → verde.
2. `python3 -m compileall -q asm tests`.
3. Nenhuma string sensível (hostname interno, IP privado, token) em arquivo versionado.
4. Invariantes da §4.4 intactos.
5. `DEVLOG.md` atualizado (§2 estado, §8 rodadas, §10 pendências, §12 log) — e
   este arquivo, se arquitetura, invariantes ou modo de uso mudaram.

---

