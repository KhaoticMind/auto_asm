# AGENTS.md — objetivo, estado e continuidade do `auto_asm`

> **Leia este arquivo inteiro antes de tocar no código.** Ele é a fonte de verdade sobre
> objetivo, decisões, invariantes e estado do projeto. `README.md` é a documentação
> para o usuário final; **este** arquivo é a memória técnica entre sessões.
>
> Ao final de cada sessão de trabalho, atualize as seções **2 (estado)**, **8 (rodadas)**,
> **10 (pendências)** e **12 (log de decisões)**. Rode a suíte de testes antes de encerrar.

---

## 0-bis. COMECE AQUI (retomada em 60 segundos)

**O que é:** ferramenta de ASM autocontida (Python + SQLite, **zero dependências**) para o
ambiente externo do cliente: executa ferramentas open-source em ordem, persiste tudo num
banco canônico auditável e produz relatório + diff entre rodadas.

**Estado:** tiers 0–2 implementados e validados em rodada real; nuclei `produto` (r. 21) e
`findings` (r. 23/24) validados; `wayback` (tier 0) e `dnssec_walk` (tier 1) implementados e
validados em rodada real; suíte offline executada no Debian; 5
migrações aplicadas; versionado em git (o banco e os relatórios ficam fora, por desenho).

**Onde está tudo:**

| o quê | onde | versionado? |
|---|---|---|
| banco canônico (34 rodadas, incluindo planejadas e interrompidas) | `data/asm.sqlite3` | não |
| evidência bruta por rodada | `data/runs/run-NNNN/` | não |
| relatórios por rodada | `reports/run-NNNN.md` | não |
| escopo do cliente (**faixa /16 confirmada pelo usuário**) | `scope-*.json` (fora do versionamento) | não |
| config da última rodada | `config.json` | não |
| **recriar os três acima** | §10.2 + `config.example.json` + `scope.example.json` | — |

**Seis coisas que você precisa saber antes de mexer** (todas já custaram caro — detalhe §6):

1. `run_observations` é a **verdade por rodada**; `attribute_history` é **cálculo** sobre ela.
2. `origin='collect'` (fato de ferramenta) é **imutável**; `derive` é **substituível**
   (`Store.replace_derived` + `rebuild-history`).
3. `JOIN ... ON o.entity_key = o.entity_key` é **produto cartesiano** (já entrou 2×) —
   há teste estático em `tests/test_sql_hygiene.py`.
4. Alvo de coleta vem de `run_observations` (`run_hosts`/`resolved_hosts`), **nunca** de
   `entities.last_seen_run` (estado mutável).
5. Nada de tier 2 sem o **gate de TCP**; nenhuma rodada sem o **gate de DNS**.
6. Quatro comandos respondem quase tudo: `asm runs`, `asm diff`, `asm sql "..."`,
   `asm annotate --only providers,fingerprints`.

**Próximo passo:** camada A do D84 — falta a avaliação da primeira passada horizontal de
portas comuns; depois o coletor seguro de screenshots. A fila justa por aplicação (katana)
entrou (D86). Antes da rodada completa, levar em conta as limitações registradas em §10.

---

## 0. Convenção de sessão (leia primeiro)

| Pergunta | Onde está a resposta |
|---|---|
| O que estamos construindo e por quê? | §1 |
| O que já funciona? | §2, §3 |
| Como o dado é modelado? | §4 |
| Por que o código é assim? | §5, §6 |
| O que eu **não** posso quebrar? | §4 (invariantes), §7 (guardrails), §11.4 |
| O que falta? | §10 |
| Onde estão os achados das rodadas reais? | §9 |

**Ambiente:** Python 3.14, **zero dependências externas** (decisão deliberada, §5).
Ferramentas instaladas via `pdtm` em `~/.pdtm/go/bin/` (subfinder, dnsx, httpx, tlsx,
nuclei, katana, whatweb) + `nmap`, `masscan`, `amass`, `whatweb` no sistema.
Testes: `python3 -m unittest discover -s tests -t .`

⚠️ **`data/`, `reports/`, `scope*.json` e `config.json` contêm material sensível**
(achados, evidências brutas, IPs internos). Estão no `.gitignore`. **Não copie
hostnames, IPs internos ou tokens para arquivos versionados** — inclusive este.

---

## 1. Objetivo

### 1.1 Contexto
Usuário: analista de segurança da informação do cliente. **O objetivo do projeto é a
ferramenta**: um ASM autocontido que permite fazer descoberta E **monitorar a superfície
externa de forma contínua** — o ambiente do cliente é o primeiro *deployment*, não o
objetivo (decisão de 2026-12-16, D84). Forma confirmada pelo usuário: rodadas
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

## 2. Estado atual

**Atualização 2026-12-16 — camada A do D84 (fila justa do crawl, D86):** o passo
`endpoints` (katana) passou a agendar **uma invocação por aplicação** (semente
`(host, porta)`, D85), em ordem determinística, com o orçamento da etapa
(`endpoint_step_timeout_s`) **repartido igualmente** entre as apps pendentes — o que uma
não usa volta pro pool. O total não muda (divisão do que já existe, não teto novo, D49/D53);
apps não iniciadas por orçamento são contadas (`endpoint_seeds_not_attempted`), nunca
sumidas. Retomada (`--resume`) é por aplicação. `endpoint_queue_mode=sequential` mantém o
comportamento antigo. Suíte: **356 testes** verdes.

**Atualização 2026-12-16 — camada A do D84 (fechamento do ciclo de descoberta, D85):** a
fase de fechamento (`_close_discovery`) roda no fim de toda rodada não-dry-run: nomes
descobertos tarde (SAN, NSEC walk, PTR promovido, host do crawl) são resolvidos
(`dnsx_close`) e caracterizados (`httpx_close`/`tlsx_close`) na MESMA rodada, em laço
limitado por `discovery_close_rounds` (default 2); excedente contado em
`discovery_close_pendentes`. Seleção de SAN por rodada (não existência global),
sementes web por `(host, porta)` e porta do serviço lida do label no relatório (D85).

**Avaliação de cobertura 2026-11-03:** Katana já usa `breadth-first`, mas a estratégia
por si só não garante justiça entre sementes nem retomada por URL. A fila de execução é
linear: PTR e DNSSEC chegam depois do HTTP, e a resolução extra dos SANs só ocorre no
fim; nomes novos dessas fontes não recebem toda a caracterização na mesma rodada.
`web_seeds` reduz scheme e porta a um valor por host. O sweep usa `-Pn` e todas as
portas por bloco, sem uma primeira passada horizontal de portas comuns. Ver §10.

**Atualização 2026-11-02 — descoberta ampliada:** removidos da configuração operacional
os tetos de quantidade de Nuclei, identificação Nmap, DNSSEC, URLs/hosts Wayback,
sitemaps, alvos web, blocos e endereços. O Nmap usa `full` (portas TCP 1–65535),
Subfinder solicita todas as fontes e Wayback solicita os quatro provedores disponíveis;
fontes podem exigir credenciais ou falhar. PTR usa a faixa declarada e reuso de blocos e
alvos Nuclei fica desativado. Katana usa crawl profundo e limita requisições aos domínios
declarados, sem seguir redirects. Sitemaps são lidos em fluxo, inclusive gzip; zero
desativa o limite de tamanho. DNSSEC aceita zero para passos ilimitados com prazo por zona.
Taxas, timeouts e políticas de escopo continuam aplicáveis (§10). XML Nmap incompleto
preserva os resultados, registra a falta e não marca o bloco como concluído; falhas e
timeouts fazem a rodada ficar parcial em vez de encerrar ausências como medidas.

**Preferência do operador (2026-11-02):** descoberta Wayback deve buscar o máximo
possível; `wayback_max_hosts=0` e `wayback_max_urls=0` na configuração operacional.
O limite de hosts é opção desativada, não recomendação para a rodada completa. Há
timeout por consulta e por etapa; o teto de hosts não acelera o download da fonte.

**Atualização posterior em 2026-11-02:** Wayback aceita `wayback_max_hosts` (0 sem
teto), preserva caminhos dos hosts aceitos e conta hosts únicos excedentes. CLI fecha
conexões SQLite; corrigida a divisão de faixas para incluir todos os endereços do CIDR,
inclusive extremos. Marcadores de blocos são v2 e reuso exige o mesmo escopo e vantage.
Escopo só-CIDR registra saúde, cobertura, vantage e veredito na entidade `ipnet:`.
Histórico não encerra valores de outro escopo ou de outra definição do mesmo escopo; coletas parciais ou com erro não
encerram ausências; replay ignora ausências de rodadas incompletas.
Suíte mais recente no Debian: **334 testes passaram**, sem `ResourceWarning` na execução.

**Atualização 2026-11-02 — Debian 13.7 nativo:** Python 3.13; ferramentas de
coleta instaladas neste ambiente e caminhos ProjectDiscovery registrados no `config.json`
local. Corrigido fechamento dos pipes do Runner e teste DNS independente de executável;
Azure ServiceTags passa a descobrir o link oficial atual. Relatório separa achados Nuclei
informativos, com observação agrupada por template para rodadas novas; rodadas antigas
não permitem associar com segurança template e severidade quando há múltiplos achados.
O coletor de screenshot continua pendente por restrição de escopo do navegador (§10).
Suíte offline anterior: **310 testes passaram** no Debian; os avisos de conexão SQLite
foram posteriormente rastreados e corrigidos na CLI (ver atualização acima).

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
| 17 | `nuclei` | nuclei | 2 | **confirmação dirigida** por workflow do produto (`produto`) ou por tags de exposição (`findings`) — D56/D77 |
| 18 | `nmap` | nmap | 2 | serviço/versão (`-sT -sV --version-light`) **só nas portas abertas**, com fila de identificação pendente |
| — | `annotate`/`audit`/`diff`/`report`/`export` | — | — | derivação, veredito da medição, comparação, relatório (view), banco autocontido |
| — | `gowitness` (screenshot) | gowitness | 1 | 🟡 instalado (v3.2.2 + chromium); **coletor não escrito** |

Após a fila linear, o pipeline roda a **fase de fechamento do ciclo de descoberta**
(D85): `dnsx_close` resolve os nomes sugeridos por fontes tardias (SAN, NSEC walk,
promoção de PTR, host alcançado pelo crawl) e `httpx_close`/`tlsx_close` os
caracterizam, em laço limitado (`discovery_close_rounds`, default 2). O excedente é
contado (`discovery_close_pendentes`), nunca sumido.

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
| `asm/pipeline.py` | orquestra a rodada | semente do escopo, gate, passos, `close_absent` |
| `asm/diff.py` | diff entre rodadas | por **conjunto**, não valor-a-valor |
| `asm/report.py` | relatório Markdown | **view pura do banco** (§6.6) |
| `asm/export.py` | SQLite autocontido por rodada | usa `ATTACH` + `CREATE TABLE AS` |
| `asm/cli.py` | argparse | strings de usuário em pt-BR |
| `asm/migrations/*.sql` | schema versionado | `0001_init`, `0002_run_scope_snapshot` |

### 2.3 Números do banco atual (`data/asm.sqlite3`)
- **34 rodadas registradas** no banco atual; a 33 é o teste de rede parcial e a 34 é simulação (§8).
- `data/runs/` com a evidência bruta por rodada · `data/nmap/` com os 108 XML antigos do operador (36 MB, agora ignorados pelo git) · `reports/run-NNNN.md`
- Testes offline; execução e avisos mais recentes estão nas atualizações acima (D17).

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
python -m asm export --run 7 --out rodada-7.sqlite3 # banco autocontido da rodada
python -m asm import pacote.sqlite3 --evidence-dir pasta/  # traz rodada coletada em outra rede
python -m asm report --run 7 --from 6 --out r7.md
python -m asm suppress add 'padrão.*' --reason 'risco aceito'
```

Flags úteis: `--only a,b` / `--skip c` (seleção de passos), `--max-tier 0..3` (só reduz),
`--allow-unauthorized` (só laboratório), `--skip-dns-health` (não recomendado),
`-v`/`-q`, `--json` (antes ou depois do subcomando).

**Configuração relevante** (`config.json`, ver `config.example.json`):
- `dnsx_resolvers`: **vazio = usa `/etc/resolv.conf`** (decisão §5, lição §6.1).
  Em rede corporativa, o egress para 1.1.1.1/8.8.8.8 costuma ser bloqueado.
- `dns_control_names`: nomes que **obrigatoriamente** resolvem; usados só pelo gate.
  Não são alvos de coleta. Hoje: `one.one.one.one`, `dns.google`.
- `dnsx_retry` / `dnsx_timeout_s` / `dnsx_threads` / `dnsx_rate_limit`: ajuste de custo.
  Valores usados no cliente: `retry=1`, `timeout=3`, `threads=150`, `rate_limit=150`
  (deliberadamente modesto para não degradar o resolver corporativo).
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
- `subfinder_all` (True), `subfinder_sources`/`subfinder_exclude_sources` (vazios), `subfinder_provider_config` (vazio = default do subfinder).
- `whatweb_enabled` (True), `whatweb_aggression` (1 = 1 requisição/alvo), `whatweb_max` (0 = sem teto), `whatweb_threads` (10).
- `nuclei_mode` (`product` | `findings` | `off`), `nuclei_templates_dir` (vazio = `~/nuclei-templates`).
- `known_paths_enabled` (True), `known_groups` (`exposicao,diagnostico,admin,api,estado`).
- `baseline_enabled` (True), `baseline_path` (`/.asm-baseline-7f3a9c-nao-existe`, registrado na rodada).
- `endpoint_http_max` (0 = sem teto; teto da caracterização por caminho se você definir), `endpoint_http_rate_limit` (20), `endpoint_http_threads` (10), `endpoint_http_timeout_s` (12), `endpoint_http_retries` (2), `endpoint_edge_max_bytes` (4096: resposta curta de bloqueio é tratada como página de borda, com evidência).
- `endpoint_discovery_mode`: `published` (robots/sitemap + crawl raso) | `crawl` (+JavaScript/XHR/formulários, padrão) | `off`; `endpoint_depth` (0 = sem teto prático), `endpoint_max_hosts` (0 = sem teto), `endpoint_rate_limit` (15), `endpoint_concurrency` (5). **`-aff` (preencher formulário) nunca é usado: escrever no alvo é tier 3.**
- `endpoint_queue_mode` (D86): `fair` (padrão — uma invocação do katana por aplicação,
  orçamento repartido) | `sequential` (comportamento antigo: uma invocação com todas as
  sementes). Valores em **inglês** (projeto público; antes `justa`/`sequencial`).
- `audit_window` (10), `audit_min_inputs` (20: entrada pequena não é julgada),
  `audit_collapse_factor` (0.35 × máximo histórico), `audit_suspect_factor` (0.7),
  `audit_hard_floor` (0.05 sem histórico), `audit_max_inconclusive` (0.25 de `no_answer`).
- **Varredura de portas**: `nmap_sweep_enabled`, `nmap_sweep_block_prefix` (27 = 32 IPs),
  `nmap_sweep_ports` (`full`), `nmap_sweep_timing` (`-T3`), `nmap_sweep_min_parallelism`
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
  Valores do cliente: `50/100/10/1`. `http_tls_grab=false` (TLS é do tlsx, evita duplicar).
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
`parent_domain`, `source` (`subfinder:<fonte>`), `asn`/`asn_org`/`asn_country`, `cdn`,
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

## 5. Decisões de projeto (ADR-lite)

As decisões abaixo registram também políticas históricas: a atualização de 2026-11-02
na seção 2 substitui os defaults antigos de fontes, reuso e catálogo de portas.

| # | Decisão | Justificativa |
|---|---|---|
| D1 | **Um banco canônico, não um SQLite por rodada** (ideia original do usuário) | N bancos = N esquemas irreconciliáveis, sem histórico e sem migração. `asm export --run N` entrega o banco por rodada como view materializada — os dois mundos. |
| D2 | Rodada = `run_id` | diff, proveniência e auditoria viram SQL. |
| D3 | Zero dependências (só stdlib) | ambiente corporativo/isolado, sem `pip`. |
| D4 | Coletores **declarativos** (template method em `base.py`) | adicionar ferramenta = ~40 linhas, sem repetir escopo/timeout/proveniência. |
| D5 | Gate de saúde de DNS antes de coletar | "não resolve" pode ser o alvo **ou** o meu resolver (§6.1). |
| D6 | Resolver do sistema por padrão | egress DNS público bloqueado em rede corporativa; também evita vazar consulta. |
| D7 | Diff priorizado por evidência de DNS | nome novo sem registro é artefato de fonte passiva, não ativo (§6.2). |
| D8 | Tier 3 (credenciais/exploração) **fora do projeto** | risco jurídico (acesso não autorizado) e operacional (lockout/DoS); decisão consciente. |
| D9 | Strings de usuário em pt-BR, identificadores em inglês | time brasileiro + código convencional. |
| D10 | Valores truncados em 4096 chars | TXT/DKIM gigantes não incham o banco; o bruto fica no arquivo de evidência. |
| D11 | Migrations versionadas desde o dia 1 | evita o problema dos N bancos; `asm report` recusa banco mais antigo que o código. |
| D12 | **Provedor/ASN é classificação offline** (CNAME → CDN → ASN local → faixa publicada), não API externa | `dnsx -asn` devolveu JSON **sem nenhum campo `asn` e sem erro** (§6.12): depender disso produz "0 provedores" como se fosse medição. |
| D13 | **Enriquecimento é derivação sobre o banco**, com `asm annotate` | rodadas antigas ganham provedor/ASN sem recoleta (§6.6); toda observação carrega o método para auditoria. |
| D14 | Faixa de **documentação** ≠ **interna** | `203.0.113.x` e `10.x` têm leituras de risco diferentes; somar as duas distorce o achado (§6.13). |
| D15 | **httpx = fatos de HTTP; tlsx = fatos de TLS** | cada ferramenta faz o que faz melhor, sem dado duplicado no banco (§4.4.15). |
| D16 | **Descoberta por SAN de certificado** + passada extra de DNS (`dnsx_san`) | nome no escopo que não conhecíamos vira ativo e é resolvido **na mesma rodada**; nome de terceiro fica só como evidência (§6.19). *O mecanismo foi generalizado pelo D85 (`dnsx_close`); a seleção por existência global da entidade foi corrigida.* |
| D17 | **Teste nunca alcança ferramenta real** | o sandbox aponta para fake ou `/nonexistent/*`; sem isso os testes saíram para a rede e levaram 161 s (§6.22). |
| D18 | **Varredura de porta em CONNECT** (`naabu -s c`, `nmap -sT`) | SYN cru depende de raw socket e não volta em WSL2/NAT (§6.23); CONNECT não precisa de root. |
| D19 | **Gate de TCP antes do tier 2** (padrão do gate de DNS) | em rede mediada a varredura devolve "filtrada" para um controle comprovadamente aberto; abortar é melhor que reportar falso "nenhuma porta" (§6.24). |
| D20 | **Sensibilidade de porta é DERIVAÇÃO do relatório** (`asm/ports.py`) | rodada já coletada ganha a classificação sem recoleta, e não depende de qual ferramenta marcou. |
| D21 | **SO/serviço por correlação de sinais, não por `nmap -O`** | `-O` exige socket cru (não funciona em WSL2), acerta ~60-70% e é barulhento; a correlação usa dado já coletado e **declara a confiança** (§6.29). |
| D22 | **Regras de fingerprint em código versionado, não em tabela** | é lógica, não observação; melhorar regra deve ser um `git diff`, e `RULES_VERSION` vai junto na observação para auditoria. |
| D23 | **`httpx -csp-probe`/`-tls-probe` ficam DESLIGADOS** | esses flags fazem o httpx requisitar domínios de **terceiros** achados em CSP/certificado (Google, Adobe…). O guardrail de escopo não cobre o que a ferramenta faz por dentro — seria varredura de terceiro. |
| D48 | **Retomar é continuar a MESMA rodada, e a unidade é a da etapa** | nenhuma dessas ferramentas continua de onde parou (são baseadas em alvo), então `asm scan --resume N` re-executa com os alvos **sem resultado registrado naquela rodada**: bloco (`nmap_sweep_block_done`, `ptr_lookup_block_done`) na varredura e no PTR, endpoint (`nuclei_probed_<modo>`) no nuclei, semente (`endpoint_seed_measured`) no crawl. O escopo vem do **snapshot** da rodada (não do arquivo, que pode ter mudado); etapa sem marcador re-executa inteira — seguro, só desperdiça. Cobertura só é afirmada quando a etapa completa (D46). |
| D58 | **Conjunto de fontes do subfinder é política explícita — lista curada por DEFAULT** | `subfinder_sources` default = `crtname, crtsh, hackertarget, digitorus, anubis, shodanct, scanmalware, subdomaincenter, waybackarchive, commoncrawl, rapiddns` (as gratuitas que responderam de fato + 3 das 7 que só entram com `-all`, escolhidas onde o log de certificado é CEGO: histórico/passive DNS). NÃO se usa o default da versão do binário: ele muda entre versões, então "usar o default" é alvo móvel, não política. `subfinder_all` segue como opt-in e **conflita com a lista** (ConfigError: são duas políticas; escape = `--set subfinder_all=true --set subfinder_sources=`). A rodada registra `subfinder_all` e `subfinder_fontes_solicitadas`. |
| D57 | **Configuração de FONTES é parte da medição** | o subfinder tem ~40 fontes no conjunto default, mas as que exigem chave não devolvem nada sem chave: medido neste parque, só 10 podiam responder e quase tudo veio de UMA (`crtname`: 1291-1334 de ~1400 subdomínios). A rodada registra `subfinder_provedores_com_chave` (nomes, nunca valores). Sem isso, ligar uma chave apareceria no diff como "surgiram subdomínios" — falso: mudou a fonte. Chave **nunca** em `argv` (argv é evidência gravada em `tool_runs`): vai no provider-config (`subfinder_provider_config`, default do subfinder) ou no `env` do config (não versionado). |
| D27b | **Consultar provedor terceiro ≠ ampliar escopo** (correção de enquadramento) | D27 diz que **dado observado nunca amplia o escopo autorizado** — não que o escopo não possa vir de fora. O escopo é declaração humana (`domains` + `authorized_by`); crtname/hackertarget/Shodan só *propõem nomes dentro* do domínio já declarado. Consultar API com chave é a mesma classe de ação que já fazemos (egress do nome do alvo), com duas obrigações que permanecem: (1) só o nome DENTRO do escopo declarado, (2) chave não vira evidência. O que a chave muda é atribuição/cota/ToS, não o escopo. |
| D72 | **DNS reverso é FONTE de nome, não verdade sobre o ativo** | PTR é afirmação de quem administra o endereço (não de quem administra o nome): zonas distintas, administradores distintos, nenhum implica o outro. Propriedades universais: a relação é **N:N** (um nome cobre vários endereços — medido: um host do escopo = 23 endereços, outro = 7, com 3 IPs declarando o mesmo nome), o reverso pode não existir, e o **peso** da afirmação depende de quem administra a zona (o SOA diz: `hostmaster.<alvo>` = a casa). Então: `ptr` é gravado como fato do `ip:` com procedência (`ptr_zona_reversa` + resolver), a **relação** só é afirmada com **ida e volta** (`ptr_veredito`: `confirmado` / `aponta_outro_ip` / `sem_destino` / `fora_de_escopo`), e **promoção a ativo é POLÍTICA** (`ptr_lookup_promote`, default desligado) exigindo nome em domínio declarado **e** dupla prova. |
| D73 | **PTR é tier 1, não 0** | o critério do projeto não é "o alvo recebe pacote?", é "é consulta direta à superfície do alvo?" — o `dnsx` é tier 1 por isso, e PTR é a mesma classe. Como tier 0, a consulta rodaria em escopo **sem `authorization_ref`**, que é o guardrail que existe exatamente para esse caso. (`whatweb` também é tier 1 pelos mesmos motivos.) |
| D74 | **Enriquecimento ≠ descoberta: modo, com custo e linha de base diferentes** | `ptr_lookup_mode=observed` pergunta o reverso do que **já conhecemos** (centenas de consultas; a linha de base de alvos não muda). `declared` pergunta de **todo o espaço autorizado** — isso é DESCOBERTA: escala com o espaço (65 k num /16), retomável por bloco (`ptr_lookup_block_done` + janela de reuso) e **muda a superfície medida**, então vai gravado na rodada e na régua do audit. **AXFR** (transferência de zona) é opt-in separado (`ptr_axfr_enabled`, default desligado): uma requisição devolve o mapa inteiro, mas é um pedido de dump que aparece do lado de quem responde — e a recusa é registrada como fato (`ptr_axfr=negado`), nunca como silêncio. Zona que **permite** transferência é achado por si (`flag=axfr_permitido`). |
| D75 | **Medir o rendimento da fonte ANTES de adotá-la (instrumento genérico)** | o instrumento conta, para qualquer fonte: propostos, novos, novos em escopo, confirmados, sem destino e **custo por nome novo útil** — em modo observação, contra o conjunto de nomes já conhecidos e numa janela que absorve não-determinismo. Primeira medição real (rodada 17, PTR `observed` sobre 355 endereços): **28 nomes propostos, 25 confirmados, 1 novo, 0 novo em escopo → "nenhum nome novo útil"**. Ou seja: neste parque o PTR **não** é fonte de nome nova; vale como relação (25 vínculos IP↔nome confirmados) e para detectar reverso morto (2). Promover seria fé — e agora é decisão com número. |
| D71 | **`naabu` fora do projeto: a varredura por bloco é o único scanner de porta** | medido no caso em que o naabu deveria ganhar (varredura RASA, 2 portas, `/24`): naabu 5 s sem achado; nmap 16 s e **1 `conn-refused`** — que prova host VIVO, coisa que o naabu não sabe dizer (ele só imprime porta aberta). Somando: o nmap é mais rápido no perfil real do parque (30 hosts × 241 portas em 24 s contra ≥300 s do naabu em 1000 portas), dá três estados com motivo, e `nmap_sweep` **subsume o `naabu_discover`** (qualquer estado ≠ filtered prova que o host existe). Um scanner, um vocabulário, uma proveniência. O **gate de TCP** deixou de usar ferramenta: virou `socket.create_connection` (stdlib, milissegundos) — gate tem de ser controle **independente** do que valida (foi o bug do D70). Custo aceito: numa passada rasa em espaço muito grande o naabu é ~3× mais rápido; se um dia isso importar (um `/8`), volta como decisão explícita. |
| D70 | **Gate que depende do dado da rodada não prova nada** | o gate de TCP montava o controle em `_only_targets`, mas o `NaabuCollector.targets()` lia só `run_ips` (IPs observados por DNS na rodada) e ignorava o controle: numa rodada que só tem o gate o DNS está vazio, o naabu **nunca era invocado** e o gate concluía "controle não respondeu", abortando toda varredura de porta. Ficou morto porque o tier 2 não rodava no modelo novo — apareceu na primeira validação real da varredura (rodada 10) com os três controles respondendo em 0,06 s. O mesmo dia revelou o par: em `--dry-run` o gate concluía "reprovado" porque em simulação nada é executado. Lição: **gate é controle independente** — se ele depende do dado que deveria validar, ele não é gate. |
| D67 | **Informação por PACOTE > pacotes por segundo: varredura com `-T3`, retries 3 e paralelismo baixo** | medido no mesmo `/27` e mesma lista de 217 portas: `nmap -T4 --min-parallelism 200 --max-retries 1` achou **5** portas em 15,6 s; `-T4 --min-parallelism 50 --max-retries 3` achou **15** em 85,5 s; `naabu -top-ports 1000` levou ≥300 s e deu 3. E o `connect` direto (Python) provou que duas portas que o nmap rápido chamou de `filtered` estavam **abertas**. Conclusão: neste perímetro agressividade compra tempo **com mentira** — SYN derrubado sob rajada + 1 retry = falso negativo. Defaults: `-T3`, `--max-retries 3`, `--min-parallelism 50`, e `filtered` = **indeterminado**, nunca "fechado". Decisão do operador (`-T3`). |
| D68 | **Varredura em blocos de 32 IPs (`/27`): bloco é a unidade de retomada e o limite de perda** | XML do nmap **não** sobrevive a truncamento (parser tudo-ou-nada), então bloco pequeno = perda pequena: uma invocação por bloco, com sua própria linha em `tool_runs` (argv/sha256/tempo/linhas) e marcador `nmap_sweep_block_done` (só quando o bloco completa e parseia). 2.048 blocos no `/16`; ~10 s de trabalho por bloco. **Ordem**: blocos com endereço JÁ OBSERVADO primeiro, resto do espaço declarado depois (determinística e prioriza o que tem chance). **Janela de reuso** por bloco (`nmap_sweep_block_reuse_days`, 7): re-sondar o mesmo bloco em sequência perturba a medição — o mesmo `/27` deu 5, 8, 3 e 15 abertas em varreduras seguidas. O pacote mais barato é o que não se manda. Reaproveita `Scope.declared_blocks` (faixa ignorada sai com motivo). |
| D69 | **Catálogo de portas versionado (`ports@v1`) em 3 camadas** | `core` (217, derivado de `/etc/services` TCP), `moderno` (24: MongoDB 27017/27018, Elasticsearch 9200/9300, memcached 11211, Docker 2375/2376, k8s 6443/10250, Consul 8500, ZooKeeper 2181, registry 5000, Influx 8086, RabbitMQ mgmt 15672, Kibana 5601, Solr 8983, Kafka 9092, Cassandra 9042, gRPC 50051…) e `ampliado` (1.073, top do `nmap-services` **congelado**: `--top-ports` muda entre versões do nmap). Varredura usa `core,moderno`; `ampliado` é para a segunda passada dirigida. Mesmo argumento do D58 (fontes do subfinder): a lista é política, e o que o binário tem por default é alvo móvel. |
| D66 | **SYN sem resposta é CAMINHO, não identidade — liveness TCP antes de gastar sondagem de UA** | medido na rodada 7: dos **699 hosts "nunca medidos"** (449 IPs), as conexões ficavam em `SYN-SENT` (nenhum SYN-ACK) e nem `-timeout 6` do httpx nem `--open-timeout 15` do whatweb limitam a fase de connect — quem pendura é o kernel (foi isso que travou o whatweb por >1 h). Um WAF que bloqueia IDENTIDADE **completa** o handshake e depois nega `403`; SYN sem resposta é o caminho/vantage: **nenhuma identidade veria aquele host**. Consequência: o grosso dos 41,8% "não medidos" não é o alvo, é de onde medimos. O `ua_gate` passou a ter fase 1 (liveness TCP: `socket.create_connection` com prazo curto — o MESMO connect `ip:porta` que a medição HTTP já faz — em paralelo) e fase 2 (identidade) só para quem completou o TCP. Agregado próprio (`ua_gate_tcp_sem_synack`) para não misturar as duas causas de "não alcançado". |
| D64 | **Watchdog de PROGRESSO por etapa (etapa travada ≠ etapa longa)** | na rodada 7 o `whatweb` prendeu as 4 threads em `SYN-SENT` para `203.0.113.4` (IP que engole pacote no IPv4 e responde por IPv6; três hosts do escopo) e ficou **mais de 1 h sem produzir linha**; o `--open-timeout 15` do WhatWeb **não** aborta o connect, e o prazo absoluto (12 h) só cortaria no dia seguinte. A causa explica também o corte do `whatweb` na rodada 5. Agora o runner mede o tempo desde a ÚLTIMA LINHA e, passado `step_idle_timeout_s` (default **1800 s**, 0 = desligado), mata o processo e marca a etapa como **`stalled`** — parcial preservado (D47), cobertura **não** afirmada (D46), e `stalled` sai do histórico de comparação do audit. O que existia era prazo; o que faltava era olhar o progresso. |
| D65 | **`ua_gate` cobre também host NUNCA medido** | o gate nasceu olhando host com 401/403 ou `http_falhou` — mas o httpx não emite linha para alvo que não responde, então o grosso dos "não medidos" (41,8% das sementes) ficava fora justamente onde a pergunta é decisiva. Agora entra também host com A/AAAA e **nenhuma** medição de HTTP: `restrito_ao_cliente` (o navegador vê, nós não) ou `inalcancavel` (ninguém chega → é o caminho/vantage). E `requires` passou a ser vazio (dependência é dos FATOS, não de o passo rodar de novo agora), o que permite fechar a lacuna com `--resume N --only ua_gate` sem refazer 18 min de httpx. |
| D63 | **Assinatura é CÓDIGO: teste que COMPILA todas, sempre** | na rodada 7 o `known_verify` morreu inteiro (`re.PatternError: global flags not at the start`) porque `/health`, `/status` e `/version` tinham `(?m)` inline DEPOIS de uma alternação — flag inline no meio da expressão é erro de compilação em Python 3.11+. Zero veredito gravado, 69 alvos medidos, e o passo inteiro perdido por causa de 3 linhas de tabela. Agora os flags são `_FLAGS` (IGNORECASE \| MULTILINE) declarados no ponto de uso e há `test_toda_assinatura_compila_e_o_multiline_funciona` compilando as 37 e proibindo `(?m)` inline. Lição genérica: tabela de regex dirigida por dados exige teste de compilação — o teste de cobertura do catálogo não pega isso. |
| D62 | **A resposta pode depender de QUEM PERGUNTA — gate de identidade (`ua_gate`)** | medido pelo operador: o mesmo host (`portal.exemplo.com.br`, IP `203.0.113.55`, AWS ALB) responde `403` de `awselb/2.0` ao UA `WhatWeb/0.6.4` e **`200` de `nginx/1.27.5`** a um UA de navegador. Nosso UA identificado (`auto-asm/0.1 (…; contato: …)`) **passou**: a lista de "known bad user-agents" pega a string do scanner conhecido. Em outros 3 hosts, navegador e nós levamos 403 igual → **é por host, não regra geral**. Novo passo (logo após o `httpx`, 1 requisição por host suspeito) re-sonda com identidade de navegador **declarada na config, gravada na rodada e citada no relatório** e classifica: `restrito_ao_cliente` (navegador vê o que nós não vemos → `flag=ua_restricted` + `ua_gate_tech`/`ua_gate_server`/`ua_gate_title` = tecnologia ATRÁS do filtro), `negado_para_todos` (recusa do vhost) e `inalcancavel` (nem o navegador chega → é o caminho/vantage). Sem isso, um host "só-visível-para-navegador" entrava como "fechado" e a medição dele era nula em silêncio. A tecnologia vista atrás do filtro fica em atributo separado (`ua_gate_tech`) para não inflar o inventário do parque. O UA entra na régua de política do audit (D59): trocar de identidade não pode virar "queda de rendimento". |
| D61 | **`200` não é evidência de existência — o caminho conhecido é confirmado por ASSINATURA DE CONTEÚDO** | o passo `known_paths` **triaga** (status + procedência) e o `known_verify` **afirma** (2xx **e** o corpo casa o formato esperado do caminho: `/.git/HEAD` = `^ref: refs/\S+$`, `phpinfo` = `PHP Version`, `.env` = ≥2 linhas `CHAVE=`). Motivo medido na rodada 5: dos 2.143 caminhos "existentes" por status, 1.289 tinham corpo **idêntico** ao controle, 209 eram de host sem controle medido e, dos 645 restantes, **5 de 5 verificados ao vivo eram página genérica** (index.html de SPA Angular com roteamento no cliente, página de erro do IIS devolvendo `200`, corpo vazio). Vereditos: `existe` / `indeterminado` (2xx sem o conteúdo esperado ou sem assinatura) / `acesso_bloqueado` (401/403 — **nunca** existência, decisão do operador: "negar tudo o que não está mapeado faria tudo existe") / `pagina_padrao` / `ausente` / `redireciona`. Assinaturas versionadas (`knownsig@v1`), evidência saneada e curta, e em `exposicao` a evidência é **o nome da chave** até o `=` (`DB_PASSWORD=<redigido>`) — valor de segredo nunca entra no banco. |
| D59 | **A POLÍTICA da etapa entra na régua do audit (não só o perfil de velocidade)** | `-d 3 -kf all` x `-d 1` (D50) dá rendimento diferente **por desenho**: a rodada 5 foi acusada de `endpoints` colapsada (3402 linhas contra 50863) quando a causa era a minha própria mudança de profundidade. O audit deriva a política do **argv registrado** (`policy_argv_keys` por coletor: só flags de COBERTURA — `-d`, `-kf`, `-s`, `-all`, `-sources`, `-a`, tipos do dnsx) e, se mudou, emite **`n/a` = "não julgada"** em vez de queda. Fonte = argv e não observação, por ser **retroativa** (a rodada 5 rodou antes de `endpoint_policy` nascer). Flag de evidência (`-hash md5`) NÃO é política. |
| D60 | **Contador de etapa estourada não pode contar duas vezes** | no caminho de timeout/erro o `parse` rodava sobre a saída INTEIRA depois de os lotes já terem rodado o mesmo `parse`: `known_present` 4286 contra **2143** fatos no banco, `whatweb_measured` 3268 contra **~1634**. Os fatos estavam certos (o store deduplica); o agregado mentia — e é o agregado que o audit/relatório leem. Agora o caminho de falha usa `_parcial`. |
| D54 | **Descoberta de tecnologia é de motor de fingerprint, não do nuclei** | medido na MESMA resposta (servidor local): `nuclei -tags tech` (1216 templates) fez ≥800 requisições contra UM endpoint e não terminou em 180 s; `nuclei -t tech-detect.yaml` fez 1 requisição e **perdeu WordPress e jQuery** (o próprio projeto pede migrar: issue #6336); `httpx -td` fez 1 requisição e acertou 6 tecnologias com versão; `whatweb -a 1` fez 1 requisição e acertou 13 plugins. O nuclei é motor de *confirmação*: uma requisição por template é a arquitetura dele. |
| D55 | **`whatweb` entra como segundo motor (`tech_whatweb`) + `tech_by`** | 1849 plugins, `-a 1` = 1 requisição/alvo (default). Vocabulário separado porque as bases são diferentes (`JQuery` × `jQuery`): juntar num atributo só criaria duas grafias do mesmo produto sem procedência. `tech_by` (`httpx@x`, `whatweb@y`) diz QUEM mediu — sem isso, trocar de motor apareceria como mudança de tecnologia. Privacidade: só nome de plugin + versão em formato de versão; `string` casado na página (token/PII), `Email`/`Account`/`PasswordField` nunca entram; cookie vira nome. |
| D56 | **`nuclei_mode=product`: confirmação dirigida por workflow** | o modo `tech` foi aposentado. `product` (valor em **inglês** desde a renomeação de publicação; antes `produto`) casa o nome da tecnologia MEDIDA com os workflows instalados (`<produto>-workflow.yaml`), que por construção rodam o detector do produto e só então os templates dele. Casamento por **token inteiro** (não substring: `os` casaria dentro de `postgres`), tolerando vocabulários (`F5 BigIP` → `bigip-workflow`, alias vindo do detector citado no workflow). Produto medido SEM workflow não é silêncio: vira `nuclei_produtos_sem_workflow`. Medido no parque: das 30 tecnologias por endpoint da rodada 4, 12 têm workflow (apache, bigip, centos, gitlab, grafana, jenkins, jira, mysql, sonarqube, tomcat, wordpress, zabbix) e 18 não (IIS, PHP, OJS, Power BI, nginx, jQuery, React…). |
| D52 | **Caminhos básicos/conhecidos: catálogo curado e versionado (`known@v1`)** | passo `known_paths` (37 caminhos aprovados item a item pelo operador, em 5 grupos: `exposicao` 7, `diagnostico` 10, `admin` 9, `api` 8, `estado` 3). **Crawl é meio (D50); este passo é o oposto de mapa**: perguntas certeiras cujo acerto *é* o achado (segredo exposto, console acessível, admin publicado, doc de API). Só GET, nenhuma tentativa de credencial. Interpretação: **`401`/`403` = EXISTE e protegido** (tratar `>=400` antes marcaria todo painel como inexistente — o teste pegou), `3xx` redirecionamento, `>=400` ausente, e resposta com o corpo do controle = `known_soft_404` (senão 37 caminhos "existiriam" em todo host com catch-all). |
| D53 | **Orçamento de etapa = 12 h configurável (backstop), não 30 min** | decisão do operador: nada é cortado por relógio curto; o que existe é um teto alto para uma ferramenta travada não pendurar a rodada. Timeout **por requisição** continua sendo parâmetro de medição (encurtar fabrica falso negativo). |
| D49 | **TETO DE INVESTIGAÇÃO NÃO É DEFAULT DA FERRAMENTA** — dentro do escopo, mede-se **tudo**. Limitar quantos hosts/endpoints/alvos serão investigados é decisão **explícita do operador**, que deve vir com a razão proposta; a ferramenta nunca limita por conta própria nem "para caber no tempo". Por isso `endpoint_max_hosts`, `endpoint_http_max`, `nuclei_max_targets`, `published_max_sitemap_fetches` e `dns_verify_max` têm **default 0 = SEM TETO**; quem quiser teto, define — e o excedente fica **contado** (`*_truncated`), nunca sumido. O que existe por desenho é o **orçamento de tempo por etapa** (não reduz escopo, só interrompe com parcial preservado) e o perfil `long` (D43; antes `longa`) para rodar o quanto for preciso. Erro meu corrigido em 2026-10-12: eu havia embutido `endpoint_http_max=2000` e isso deixou 750 endpoints em escopo sem caracterização na rodada 4. |
| D50 | **Crawl é MEIO, não fim** | o objetivo é tecnologia e vulnerabilidade, não mapa do site. Profundidade default **1** (raiz + links diretos), `-kf` removido (arquivos declarados vêm do passo `published`, determinístico) e `-s breadth-first` (se truncar, corta raso e uniforme). Caminhos declarados por `robots`/`sitemap` **são** medidos depois, porque é ali que mora o achado. |
| D51 | **`200` não é "existe": caminho de CONTROLE por host** | passo `baseline` pede um caminho que sabidamente não existe e guarda status + **hash do corpo**. `200` no controle ⇒ `flag=soft_404` (catch-all) e o host é marcado; arquivo declarado com o **mesmo corpo** do controle não é contado como existente (`declared_soft_404`), endpoint com o mesmo corpo vira tipo `catch_all`. Mesmo princípio dos gates de DNS/TCP: provar o negativo com controle. Medido antes disso: `agents.txt` "presente" em 66 hosts (era catch-all). |
| D45 | **Banco só na thread principal; a thread de drenagem faz I/O** | a observação de lote rodava dentro da thread que lê o stdout, e a conexão `sqlite3` pertence à thread principal: **toda gravação incremental falhava**, engolida pelo `except` de robustez. A thread agora só escreve arquivo/hash e empurra linhas numa fila; o lote é observado na thread principal (o teste pegou — era invisível de outro jeito). |
| D46 | **`parse` é por ITEM; agregado é no FIM** | com observação em lotes, `parse` não pode emitir contagem/cobertura (número parcial de lote é número errado, e rodar por lote multiplica trabalho de rede — a sondagem de RCODE rodaria por lote). Agregados vão para `extra_observations`, que recebe `resultado_status`: **cobertura só é afirmada se a etapa COMPLETOU** (afirmar cobertura sobre saída parcial é o erro de sempre com outra roupa). Coletor cujo parse precisa da saída inteira (XML do nmap, contagem de rótulos do wildcard) declara `batch_parse = False`. |
| D47 | **Evidência, hash, contagem e linha em `tool_runs` nascem no primeiro segundo** | etapa morta aos 29 de 30 minutos deixa o que coletou (arquivo + proveniência + fatos dos lotes já observados), não zero. |
| D43 | **Perfil de velocidade é pacote de política e parte da identidade da medição** | `speed_profile` = `normal` (`{}`, usa os defaults) \| `gentle` \| `aggressive` \| `long` (valores em **inglês** — projeto público; antes `gentil`/`agressivo`/`longa`); aplicado como **base** no `Config.load` (defaults → perfil → config do operador → CLI: chave explícita sempre vence). Gravado na rodada (`speed_profile`) e mostrado no relatório; o **audit só compara histórico de perfil igual** (comparar `gentle` com `aggressive` seria "queda de rendimento" que é perfil, não medição). `long` troca orçamento por relógio por **orçamento por trabalho** (taxas baixas + 12 h/etapa) — é o perfil para "rodar a noite inteira" terminar o percurso. O que protege de bloquear a nós mesmos é a taxa **por host** (`-hrl`), porque o risco escala com requisições por host, não com o total. |
| D44 | **Medição implícita é medição não declarada** | o katana rodava com `-retry` default da ferramenta e sem limite por host; agora `endpoint_retry`, `endpoint_strategy` (**`breadth-first`**: se truncar, corta raso e uniforme em vez de galho aleatório) e `endpoint_host_rate_limit` (`-hrl`) são explícitos, registrados no argv e no perfil. |
| D41 | **[IMPLEMENTADO] Superfície DECLARADA pelo dono é passo próprio, determinístico** | coletor `published` (httpx `-json -irr`, que traz o corpo no JSONL — verificado) busca **1×/host/rodada** uma lista versionada de arquivos: **core** `/robots.txt`, `/sitemap.xml` (+ `Sitemap:` de dentro do robots), `/.well-known/security.txt`; **ampliado** `/.well-known/openid-configuration`, `/crossdomain.xml`; **emergente** `/agents.txt`, `/.well-known/agents.txt`, `/agents.json`, `/llms.txt`, `/ai.txt` (~10 req/host, contra dezenas de um crawl). Motivo: é **determinístico** (2 requisições por host, sem escalonador), tira o acoplamento `-kf all`↔`-d≥3` e substitui boa parte do crawl pela superfície que o dono publica. Parse: `Disallow`/`Allow`/`Sitemap` (robots), `<loc>` e índice de sitemap (recursão limitada, `.gz` via stdlib), `Expires:`/tipo de contato do `security.txt` (validade expirada é achado), `issuer`/`authorization_endpoint`/`token_endpoint`/`jwks_uri` do openid, `allow-access-from domain="*"` do crossdomain, presença+chave de topo do `agents.json`. Guarda-se **hash + tamanho** do arquivo (não o conteúdo) — "o robots mudou" fica diffável. |
| D42 | **[IMPLEMENTADO] `declared_by` é PROCEDÊNCIA, não tipo** | caminho vindo de arquivo declarado recebe `declared_by = robots/sitemap/agents/openid` (multivalorado) e o `endpoint_kind` continua sendo **medido**. Assim preserva-se a pergunta que mais interessa: *quais caminhos que o dono **declarou** respondem 200?* (e quais `Disallow` estão acessíveis de fora). Se `declarado` fosse tipo, a medição o sobrescreveria e a informação se perderia. Relatório mostra "declarado" na coluna de tipo. |
| D40 | **Semente não alcançada é "não medido", não "sem caminhos"** | o katana emite uma linha por URL **buscada**: semente sem linha = host não respondeu, recusou ou o crawl foi cortado. Marca o host (`flag=endpoint_seed_nao_medido`) e conta no escopo (`endpoint_seeds_measured`/`endpoint_seeds_not_measured`/`endpoint_seed_fail_ratio`); o audit julga por essa razão (sinal **causal**, limite `audit_max_inconclusive`) e a queda de rendimento (D38) passa a ser explicação secundária. Retrospectivo: **38,6% (rodada 1) e 43,4% (rodada 2) das sementes nunca foram alcançadas** — a camada de endpoint nunca teve cobertura completa, e a queda de rendimento também teve componente de profundidade por host (21 vs 7 linhas por host alcançado). |
| D38 | **Etapa de descoberta é julgada por QUEDA, não por aproveitamento** | `grow` (subfinder, crawl, enumeração) não tem razão saída/entrada que sirva de régua — o que se mede é o **rendimento absoluto** contra o máximo histórico **comparável** (`audit_input_tolerance`: mesma ordem de grandeza de entrada, piso E teto — senão rodada `--only` vira falso alarme). Caso real: crawl de 3.967 → 1.198 linhas e nada avisou. |
| D39 | **O enumerador de caminho NÃO é determinístico — a camada de endpoint se lê pelo ACUMULADO** | katana, mesmas sementes e mesmas flags, exit 0 nas duas rodadas: 999 endpoints numa, 773 na outra, **588 em comum**, 411 só na primeira, 185 só na segunda. Ou seja: o conjunto por rodada é uma *amostra* do espaço, não um censo. `entities` (first_seen/last_seen) guarda a união; `run_observations` de uma rodada é o retrato daquela amostra. Relatório deve dizer as duas coisas, nunca só a da rodada. |
| D36 | **O gate de TCP é declarativo, não "todo tier 2"** | ele existe para provar o caminho antes de **varredura de porta** (onde silêncio é ambíguo). Passo que já fala HTTP com URL conhecida não pode ser bloqueado por controle de porta morto — `needs_tcp_gate` marca quem precisa (`nmap_sweep`). O gate em si é **socket stdlib**. |
| D37 | **nuclei: lote por rodada, retomável, e nada sai para terceiro** | 760 templates de tecnologia × centenas de endpoints é ordem de centenas de milhares de requisições: o passo mede `nuclei_max_targets` endpoints por rodada (raiz primeiro), **retoma** na seguinte (`nuclei_reuse_days`) e marca o lote inteiro como medido — inclusive alvo sem achado, senão a mesma leva volta toda rodada. **A janela de reuso é POR MODO (D77)**: o marcador é `nuclei_probed_<modo>`, porque `produto` e `findings` são medições distintas. `-ni` (sem interactsh) e `-etags intrusive,dos,fuzz,brute-force,headless,file,code` são **invariantes de código**, não configuração: OAST manda dado do alvo para terceiro. |
| D77 | **A janela de reuso da etapa tem de incluir a POLÍTICA da etapa** | medido na rodada 23: a janela do nuclei usava o marcador genérico `nuclei_probed`, então rodar `produto` numa rodada fazia a passada de `findings` **pular em silêncio** os endpoints que o produto acabou de tocar (10 de 33 ficaram de fora). É a mesma família de erro de D59 (política entra na régua do audit) e do `speed_profile` (D43): medir numa política e comparar/pular com outra é falso negativo silencioso. Correção: o marcador carrega a política — `nuclei_probed_produto` e `nuclei_probed_findings_<hash de tags|severity>` (retomada na rodada **e** janela entre rodadas leem o mesmo), com teste que falha antes do fix. Mudar a política fina do `findings` (tags/severidade) também invalida a janela, não só a troca de modo. |
| D76 | **Resolver: nenhum caminho para resolver público é escolha explícita** | `dnsx` sem `-r` cai em resolver público (`8.8.4.4`/`1.0.0.1`, medido ao vivo): em rede isolada isso vaza a consulta do alvo para terceiro e ainda pode falhar. `Config.allow_public_dns_resolvers` (default `False`) + `--allow-public-resolvers` na CLI: sem resolver configurado e sem a flag, o gate de DNS reprova e os passos de DNS (`dnsx`, `wildcard_dns`, `ptr_lookup`, `ptr_axfr`) **avisam e não executam**. Resolver do sistema continua sendo o default (D6). |
| D35 | **"Aplicação" não é sinônimo de "caminho"** | o crawl traz bundle JS, CSS e imagem como endpoint (correto no modelo de endereço), mas contá-los como aplicação distorce o relatório. `endpoint_kind` (derivação `endpointkind@v1`) classifica em `aplicacao`/`api`/`estatico`/`erro`/`bloqueio`, com precedência documentada: borda > content-type de máquina > arquivo (content-type ou **extensão**) > prefixo de caminho > erro. Só `aplicacao` e `api` contam como aplicação. Medido na rodada 1: **423 de 906 eram estáticos** — quase metade do que seria contado como aplicação. |
| D34 | **Passo longo dá sinal de vida na tela** | a saída é lida **em fluxo** (threads de drenagem nos dois tubos) com heartbeat em `progress_interval_s` (30 s): uma rodada de 15 min não pode parecer travada. O dado não muda (mesmo arquivo, mesmo sha256). O prazo é aplicado por **espera temporizada**, não por leitura — senão o timeout só era notado quando o filho voltava a falar. |
| D32 | **O teto de qualquer passo vem de POLÍTICA, nunca do tamanho observado de um alvo** | os limites (taxa, concorrência, teto de itens, tempo) têm default justificável *a priori* (cortesia/ruído), e o excedente é **contado** (`*_truncated`). Dimensionar o passo depois de medir um alvo específico é embutir o cenário no desenho. |
| D33 | **Zerar o banco é operação de primeira classe — e ARQUIVA, não apaga** | `asm reset` move o banco para `data/asm-prev-<ts>.sqlite3`, a evidência para `data/runs-prev-<ts>/` e escreve manifesto JSON (quando/por quê/quantos/versão). Exige `--yes`. Modelo e semântica de medição mudam; histórico medido sob regra antiga não vira baseline, vira ruído. |
| D31 | **Endereçamento em camadas: a chave diz qual degrau foi endereçado** | `ip` → `service:ip:porta` → `host` → `service:host:porta` → `endpoint:host[:porta]/caminho`. Tecnologia não é atributo do host: `/` pode ser IIS, `/api` Tomcat e `/portal` outra coisa, e o mapa `N hostnames ↔ 1 IP ↔ M backends` **não é bidirecional**. Cada coletor grava **na camada que endereçou** e promoção para cima só por derivação com evidência (`origin=derive`). Máquina física sem LB é o caso degenerado, não um caso especial. |
| D30 | **A rodada carrega o veredito da própria medição** | `asm audit` compara o aproveitamento de cada etapa com o máximo histórico do mesmo escopo e com a fração de DNS inconclusivo. Cada coletor **declara** o que espera de si (`yield_expectation`: high/low/grow/n/a) — nada de regra por ferramenta no audit. Veredito gravado em `measurement_verdict`. Efeito colateral revelador: **14 das 16 rodadas antigas são `colapsada`/`suspeita`** (DNS inconclusivo de 46–56% em quase todas). |
| D26 | **Ativo só-IP é invisível a pipeline orientado a nome** | varredura de porta cobre `observed` (IP com nome) **e** `declared` (espaço da faixa autorizada), com portas de descoberta e cobertura incremental por bloco. Sem isso, VIP sem DNS e interface de gerência não existem no relatório. |
| D27 | **Escopo é declaração humana; dado nunca amplia escopo** | faixa derivada de SPF/ASN/PTR (SPF lista *terceiros*) entra como inventário, jamais como alvo. Varredura de espaço declarado exige `authorized_by` por faixa — e falha no preflight, não no meio da rodada. |
| D28 | **Dependência por camada lógica, não pelo último passo que deu certo** | o tlsx consumia o *sucesso* do httpx: numa rodada com 15 respostas HTTP, testou 15 hosts. Cada passo declara a camada de que precisa (endereço, nome, porta) e o fallback tudo-ou-nada é proibido — sucesso parcial desligava a completude em silêncio. |
| D29 | **O que não foi medido é fato registrado** | cobertura de varredura (declarado/sondado/blocos) e motivo de faixa pulada entram no banco e no relatório. "Não varri" não pode ser indistinguível de "não existe". |
| D25 | **ASM externo é medido da Internet, não de dentro da empresa** | o objetivo é ver o que o atacante vê: vantage interno distorce (WAF com IP em allowlist, DNS interno, proxy). Vantage ideal = VPS/IP público **fixo entre rodadas**; comparar rodadas de vantages diferentes exige aviso explícito no relatório. |
| D24 | **Cookie/header entram como sinal de fingerprint** | WAF/F5 reescreve o `Server`, mas **não** o cookie de sessão: `JSESSIONID`→Java, `ASP.NET_SessionId`→.NET, `BIGipServer`→F5, `OSVisitor`→OutSystems. É como se vê a aplicação atrás da borda (§6.29). |

---

## 6. Lições caras (aprendidas em rodada real — não repetir)

### 6.1 Resolver bloqueado → 25.512 falsos "sem DNS"
O `dnsx` usa resolvers públicos por padrão. Com egress UDP/53 bloqueado ele não resolveu
**nem** `one.one.one.one`. A rodada terminou `done` e gravou 25.512 observações
`dns_status = no_answer` — um relatório inteiro de falsos "candidato a subdomain takeover".
→ Corrigido com D6 (resolver do sistema) + D5 (gate com aborto). **Diagnóstico custa 30 s;
a rodada inteira, se não houver gate.**

### 6.2 Fontes passivas são voláteis
Duas enumerações idênticas com 2 s de intervalo: 25.531 × 25.514 nomes, **424 só numa, 407
só na outra (3,2%)**. A fonte `anubis` injetava 22 mil nomes placeholder em `example.com`.
Depois de curar, o churn residual foi de **13%** (487 novos / 489 removidos, só **zero**
com registro DNS). → `subfinder_exclude_sources` + priorização por evidência (D7) +
**atribuição do ruído à fonte** (a proveniência `source` permite dizer "100% dos novos
vieram de `subfinder:subdomaincenter`").

### 6.3 Exclusão que persistia entre rodadas
`exclusion_reason` era coluna de estado e virava filtro permanente de coleta: ativo
excluído por wildcard deixava de ser resolvido nas rodadas seguintes e aparecia como
"desaparecido". → invariante §4.4.3.

### 6.4 "Não medido" ≠ "não existe"
Rodada só com `subfinder` marcou 1.677 hosts como `no_dns` porque o passo de DNS não
rodou. Mesma família do §6.1. → invariante §4.4.8.

### 6.5 Diff multivalorado inventava mudanças
Comparar `ns`/`mx`/`a` valor-a-valor produzia `ns1 → ns2` **e** `ns2 → ns1`.
→ invariante §4.4.9.

### 6.6 Relatório é view, então iterar no relatório é **grátis**
`report.py` lê tudo do banco. **Alterar o relatório não exige recoletar nada** — rode
`asm report --run N --from M --out x.md` quantas vezes quiser sobre rodadas já coletadas.
Isso é o que permite o usuário pedir mudanças de relatório sem custo de coleta.

### 6.7 Sinais que a ferramenta recebia e descartava
`dnsx` já devolve `has_internal_ips`/`internal_ips`. Estava sendo ignorado até virar
achado de primeira classe (23 hosts com RFC1918 em DNS público no cliente).

### 6.8 Métrica que contava a coisa errada
"zonas com wildcard DNS" contava zonas **sondadas**, não **detectadas** — anunciava
wildcard onde não existia. → `Store.detected_wildcard_domains`.

### 6.9 `root_domain` vazio para host descoberto por DNS
Host criado por observação de DNS não herdava domínio-raiz e caía em "(sem domínio-raiz)"
no relatório. → `Store.root_domain_fn` + `backfill_root_domains()` no início da rodada.

### 6.10 Versão de ferramenta em saída heterogênea
`masscan -version` não existe (imprime `usage`, que contém "10.0.0"). → `_parse_version`
tenta `-version` e `--version`, ignora linhas de `usage`.

### 6.11 Testes offline com ferramentas falsas funcionam muito bem
`tests/fixtures/fake_subfinder.py` e `fake_dnsx.py` (lê `ASM_FAKE_DIR/dnsx.tsv` e
`wildcard.tsv`) permitem exercitar o pipeline inteiro sem rede. **Todo comportamento novo
deve ganhar teste dessa forma**, além do teste unitário.

### 6.12 `dnsx -asn` falha em silêncio
`dnsx -l x -a -asn -json` devolveu JSON válido **sem o campo `asn` e sem erro** (provável
dependência de API/PDCP indisponível). Um relatório baseado nisso diria "0 provedores"
como se fosse medição — mesmo padrão de falha do §6.1. → D12: ASN vem da base local
(`iptoasn`), com o path online apenas opcional.

### 6.13 Faixa de documentação não é faixa interna
Depois de classificar por IP, `203.0.113.0/24` (TEST-NET-3, usado nos testes) estava
virando "IP interno". São categorias diferentes → `internal` (RFC1918/CGNAT/ULA) e
`reservado` (loopback, link-local, documentação) agora são slugs distintos (D14).

### 6.14 Enriquecimento não pode distorcer a base
A distribuição por provedor incluía hosts **excluídos** (wildcard/fora de escopo), somando
ruído conhecido ao percentual. A anotação agora lê a observação `excluded` **da rodada**
e mantém esses hosts fora da conta (invariante §4.4.12).

### 6.15 `dnsx -cdn` funciona offline (e a chave tem hífen)
`-cdn` usa base de CDNs embutida no binário: `"cdn":true,"cdn-name":"google"`,
`"cdn-type":"cdn"`. O parser lia `cdn_name` (underscore) e gravava `cdn=true` como se
fosse nome de provedor. Corrigido — foi assim que se descobriu que o apex
do cliente está atrás de CDN do Google.

### 6.16 Produto cartesiano silencioso (`ON o.entity_key = o.entity_key`)
O `resolved_hosts` que escrevi tinha `JOIN entities e ON o.entity_key = o.entity_key`
(auto-comparação sempre verdadeira) em vez de `e.entity_key = o.entity_key`: **cross join**
que devolveu 2317 "hosts" a partir de 898. Consequências: alvos inexistentes, 10 min de
rodada em vez de 5, 26 mil observações `excluded` espúrias.
**Como descobri (guardar o método):** a *mesma* consulta digitada à mão dava 898 e a função
dava 2317. Quando dois caminhos discordam, **compare a string SQL byte a byte**
(`difflib.ndiff` no `co_consts`) — a diferença era um caractere.

### 6.17 `tlsx`: probes mutuamente exclusivos e flags que FILTRAM
`-san`/`-cn` não podem ser combinados com outros probes ("san or cn flag cannot be used with
other probes") e `-ex`, `-ss`, `-wc` são **filtros** (descartariam host saudável do output).
Solução: um único probe de certificado, sem filtros, e expirado/self-signed derivados por nós.

### 6.18 Timeout agressivo virou falso "falha de TLS"
Com `-timeout 5 -retry 1 -c 100`, 50 de 101 hosts "falharam" o handshake. Retestando os
mesmos hosts com `-timeout 15 -retry 5 -c 5`: **todos passaram**. WAF/F5 penaliza
concorrência. Defaults agora `15/5/15` (§6.1 e §6.4 são a mesma família de erro: medir mal e
reportar como fato).

### 6.19 Certificado compartilhado de plataforma poluía a evidência de SAN
`*.azurewebsites.net` traz `brazilsouth-01.azurewebsites.net`, `centralus-03...` etc.: são
da **Microsoft**, não dependência do cliente. `providers.is_platform_name()` separa
evidência útil (17 nomes de terceiros) de nome de plataforma (54, omitidos).

### 6.20 Vigência colapsava atributo multivalorado
Com o índice único por `(entidade, atributo)`, o segundo valor observado na MESMA rodada
fechava o span do primeiro (`valid_from_run = valid_to_run`): `tech`, `tls_san`, `a`, `ns`
apareciam só com o último valor em `asm show`/`current_attributes`. Migração 0003 muda a
chave para `(entidade, atributo, valor)` e `asm rebuild-history` reconstruiu tudo por replay
(129.843 spans, 0 colapsados).

### 6.21 Escopo vazando entre rodadas do mesmo banco
Um banco com dois escopos: a seleção de alvo usava `entities.last_seen_run >= run_id`, que
é **estado derivado** e pode ser empurrado para frente (alvo descartado atualiza a vida da
entidade). Resultado: uma rodada do cliente mirou 26 mil hosts de `example.com` e marcou todos
como `out_of_scope`. Correção: alvo vem de `run_observations` + filtro de escopo (§4.4.14).

### 6.27 Substring em nome curto inventou 41 hosts de "CI/CD"
Na primeira rodada da atribuição, `CI/CD / código` marcou 41 hosts porque `git` casava com
"di**git**al", `ci` com "assis**t**ncia" e `api` com "c**api**tulo". Correção: agulha de
nomenclatura casa por **token** (split em `. - _` e fronteira letra/dígito), com sintaxe
`=x` para token exato (`=dev` pega `dev-abc` e não `device`). Resultado honesto: 41 -> 5
(v1) / 23 (com a base completa). **Regra de nomenclatura sem limite de token é gerador de
falso positivo.**

### 6.28 Derivação acumulava em vez de substituir (migração 0004)
Com a vigência por `(entidade, atributo, valor)` (0003), re-rodar a atribuição com regras
melhores **acrescentava** valor: o host ficava "Windows" e "Windows Server 2019" vigentes
juntos. Correção: `origin` (`collect`|`derive`) + `derivation` (`provider@v1`,
`fingerprint@v1`), e `replace_derived()` antes de derivar. Fato coletado continua
append-only; derivação é recálculo (§4.4.20). Na prática: 614 observações derivadas
substituídas em uma chamada, com `rebuild-history` depois.

### 6.29 Três limites da atribuição, medidos e não escondidos
Na rodada 16: (a) só **312 de 1693** hosts receberam atribuição; (b) `os`/`app_server`
cobriram só 9 e 2 hosts — quem está atrás de CloudFront/F5/ELB **mascara a origem**, então
atribuir SO de origem através de WAF não é possível por fora (e isso é bom sinal);
(c) `service_kind` é inferência por **nome** (confiança medium/low) — serve para priorizar
fila de análise, não para afirmar que o ambiente é de homologação.

### 6.30 Allowlist de header por prefixo genérico guarda PII
Para "ver atrás do WAF" eu aceitei qualquer header começando com `x_` — e um teste reprovou
`x_custom_thing`. O risco real é pior: `x_user_email`, `x_forwarded_user` são PII de
terceiro. Correção: **lista explícita** de headers de identidade/infra + denylist
(`token`, `auth`, `secret`, `key`…) + saneamento de valor (query string de `Location` com
`?token=` e string longa aleatória viram `<redigido>`). Cookie: **só o nome**.

### 6.22 Testes saíram para a rede (161 s)

### 6.23 WSL2: SYN cru não retorna, CONNECT sim
O ambiente é **WSL2 com rede espelhada** (Kali, kernel `-microsoft-standard-WSL2`). Teste com
`scapy`: SYN para `scanme.nmap.org:80` (garantidamente aberto) → **sem resposta**, para todos
os alvos. Ao mesmo tempo `curl http://scanme.nmap.org` devolvia **HTTP 200 em 0,5 s**. Ou
seja: CONNECT funciona, SYN não. Consequência prática: `naabu` (CONNECT por padrão) acha
porta; `nmap` como root usa SYN e reporta **tudo `filtered`**. Correção: `nmap -sT` (D18).

### 6.24 `naabu`: valores válidos e UNIDADES
* `-top-ports` aceita **somente** `100`, `1000` ou `full`. Qualquer outro valor aborta a
  ferramenta: `[FTL] could not parse ports: invalid top ports option` (exit 1).
* `-timeout` é um *duration* do Go: passar `800` (número nu) faz um scan trivial levar
  **136 s**; `800ms` leva **2,9 s**. Medido nos dois formatos.
* Vazão do CONNECT ≈ `threads / (timeout_ms/1000)` portas/s (com 25 threads e 2000 ms dava
  ~12 portas/s: 199 IPs × 1000 portas = 4 horas). Defaults agora: 200 threads / 800 ms.

### 6.25 O cross-join voltou (2ª vez) — agora tem teste estático
Escrevi `JOIN entities e ON o.entity_key = o.entity_key` de novo, dentro do
`service_summary`: o produto cartesiano atribuiu a porta 53/tcp a `example.com` (host de
**outro escopo**) em vez do host certo do escopo. Nenhum teste funcional pegou nas
duas vezes → `tests/test_sql_hygiene.py` varre o código e falha se o padrão reaparecer.

### 6.26 A rede DO ANALISTA contamina a coleta
Durante as rodadas 10–15 o usuário trocou o resolver da máquina (e o ISP estava
instável). Resultado: rodada 15 com **1295 de 1296 hosts "sem DNS"** enquanto o gate de
saúde passava — porque o `resolv.conf` mudou *entre* o gate e o passo de DNS. Aprendizado:
(a) marcar rodada como contaminada (`runs.notes`) em vez de tratar como mudança do alvo;
(b) `flag=dns_lost` separa "resolvia e parou" de "nunca resolveu"; (c) **não mexer na rede
enquanto uma rodada roda**. Detalhe de ambiente: `/etc/resolv.conf` é symlink para
`/mnt/wsl/resolv.conf` (gerado pelo host) e **8.8.8.8/1.1.1.1 são bloqueados** neste
acesso — só o resolver do provedor (via proxy WSL) responde.
Os fixtures cobriam só `subfinder`/`dnsx`; `httpx`/`tlsx` caíram no binário real do PATH e o
E2E fez requisição de verdade em `example.com`. Correção: o sandbox aponta **toda** ferramenta
sem fake para `/nonexistent/<tool>` (D17). Testes voltaram a ~3 s.

---

### 6.32 `read_text()` de 869 MB pediu 7,8 GB de RAM
O runner escrevia a saída em disco em fluxo (correto) e depois a **trazia de volta para a memória** com `read_text()` — para logo descartá-la, porque os lotes já tinham sido observados durante a execução. Medido com o crawl real da rodada 1 (**869 MB** em disco): `read_text()` sozinho → **7.839 MB de pico**, porque o `str` do Python ocupa **4 bytes por caractere** quando o conteúdo sai do plano básico (o arquivo tinha 869 M chars). Somando `splitlines()` (que aloca a lista de todas as linhas), era o que **impedia rodar o serviço numa VM modesta**.

Correção: o texto **não** é materializado. `json_lines()` lê o arquivo **linha a linha**, `_parcial` lê só a **cauda** (`tail_lines`, memória O(restante)) e quem precisa do texto inteiro (XML do nmap, whatweb) chama `stdout_text()` explicitamente. Pico medido no mesmo arquivo: **318 MB** (o restante é churn do `json.loads`, que o alocador do CPython não devolve ao SO). Lição: **arquivo grande se percorre, não se carrega** — e "escrito em disco, lido de volta" é memória disfarçada.

Bug colateral que os testes pegaram (15 falhas): `_parcial` devolvia `stdout=""` para dizer "nada a parsear", mas com o streaming **vazio passou a significar "leia o arquivo"** — e tudo era contado duas vezes. O parcial agora também zera `stdout_path`.

**Medição de pico (rodada tier 1 real, configuração default — ~2 h 20, 4.184 endpoints):**

| processo | pico |
|---|---|
| `httpx` (é o maior: 4.184 URLs em `endpoint_http`, 20 threads) | **554 MB** |
| `katana` (crawl) | 266 MB |
| `whatweb` | 250 MB |
| **orquestrador (Python)** | **194 MB** |
| `gau` / `dnsx` / `tlsx` / `subfinder` | 51–89 MB |
| **PICO DA SOMA (orquestrador + ferramenta juntos)** | **746 MB** |

Consequência para dimensionar: **1 GB NÃO serve** (o pico de 746 MB não deixa margem para o SO); **2 GB é o mínimo e 4 GB é confortável**. A CPU não é o gargalo (o job espera rede). O pico do `httpx` escala com URLs × threads → em VM pequena, baixar `http_threads` (20→10) e/ou definir `endpoint_http_max` reduz. Quem consome memória são os **binários**, não o orquestrador — e o orquestrador só ficou em 194 MB por causa desta correção (antes, um crawl de 244 MB de texto o levaria a ~2 GB).

### 6.31 Atributo inicializado só no caminho positivo
`NmapCollector._pendentes` era atribuído **dentro** do `if pendentes:` e lido no fim do `run()`: a etapa se reportava `error` (`AttributeError`) exatamente quando **não** havia pendente — ou seja, no caso comum. O dado já estava gravado (a leitura vem depois do `observe_many`); só o relatório da etapa mentia, e o pipeline marcava o passo como falho. Descoberto em rodada real (retomada da 16), com o gate de TCP já tendo abortado a varredura. → inicializar sempre, no topo do método.

## 7. Guardrails (não afrouxar)

- `authorization_ref` obrigatório para tier ≥ 1; `--allow-unauthorized` só em laboratório.
- `tier_max` no escopo; a CLI só consegue **reduzir**.
- **IP só entra no escopo por CIDR explícito.** IP resolvido de host do escopo é
  registrado (elo nome→IP) mas **não** autoriza varredura de porta: CDN/SaaS compartilham
  IP com terceiros (no cliente: AWS ELB `sa-east-1`, Azure `brazilsouth`, Salesforce,
  SAP BTP — todos fora da faixa declarada).
- Tier 3 não é habilitado por padrão (D8), mas o **software o modela**: cada coletor declara
  seu `tier`, `asm/policy.py` recusa se `tier_max` < tier do coletor, e `--allow-unauthorized`
  só funciona em laboratório. Adicionar um coletor tier 3 (ex.: brute-force, exploração) é
  arquiteturalmente possível — requer apenas `tier = 3` + ROE explícita no escopo.
- Base legal: ativo de terceiro não se escaneia nem "de leve"; no Brasil, acesso não
  autorizado (mesmo tentativa) tem repercussão penal. Registrar a ROE em toda rodada.
- LGPD/retenção: `data/`, `reports/` e os `.sqlite3` contêm achados e possíveis dados de
  terceiros — não versionar, acesso e retenção definidos.

---

## 8. Rodadas reais executadas

**2026-11-03:** avaliação de projeto somente por leitura de código, configuração e
documentação das ferramentas; nenhuma coleta de rede do escopo foi iniciada.

**Revisão de limites:** nenhuma nova rodada real. Houve testes offline e testes de
Katana em servidores locais controlados; não representam validação da rodada completa.

**Rodada 34:** simulação (`planned`) criada durante a conferência da configuração;
não é coleta real nem prova de saúde dos gates. Mantida para auditoria.

Sem nova rodada nesta verificação. Proveniência Wayback: rodada 29 leu 153.253 linhas
em 164 s; rodada 30 recebeu zero linhas em 279 s; rodada 31 recebeu 106 em 231 s.
As fontes e o desenho de coleta diferem; os números não garantem duração futura.

**Rodadas 32–33 (2026-11-02):** 32 foi interrompida ao descobrir que a subdivisão
omitia extremos dos blocos; marcada `interrupted`, evidência parcial preservada. A 33
usou o recorte `/24` autorizado pelo usuário, `ROE do gerente` e vantage
`DEBIAN_NATIVO_HOME`: gates DNS/TCP OK, 8/8 blocos, 256 endereços, 3 serviços
abertos; PTR observed 118 endereços/3 nomes, sem confirmação de ida e volta porque
nenhum domínio está declarado; identificação Nmap OK.
Das 61.696 combinações endereço/porta do catálogo, 3 foram abertas, 23 fechadas e
61.670 filtradas/indeterminadas; o gate confirmou o caminho, mas filtro não prova fechamento.
É rodada parcial de rede (`nmap_sweep,ptr_lookup,nmap`), sem teste Wayback/HTTP/Nuclei.
O fechamento antigo encerrou indevidamente spans de outros escopos; a regra foi
corrigida e `rebuild-history` executado após backup SQLite consistente em
`data/asm-antes-reparo-historico-20261102.sqlite3`. SQL confirmou 0 spans de outros
escopos encerrados pela rodada 33. Relatório: `reports/run-0033.md`.

**Atualização 2026-11-02:** rodada 31 consta `running`, com `whatweb` também
`running`, mas não havia processo de coleta correspondente na verificação local.
Não foi retomada: a máquina/ponto de observação mudou desde sua criação. Os três
controles TCP configurados responderam no Debian; nenhuma rodada nova foi iniciada.

**Banco atual** (`data/asm.sqlite3`, começou em 2026-10-11; as rodadas anteriores — 19, ~335 k
observações — foram arquivadas por `asm reset` em `data/asm-prev-*.sqlite3`).

| # | escopo | tier | o que aconteceu |
|---|---|---|---|
| 1–3 | `cliente-externo` | 0–1 | primeiras rodadas do modelo novo; 3.461→3.631 ativos |
| 4 | `cliente-externo` | 1 | crawl profundo (`-d 3 -kf all`): 50.863 linhas de endpoint, veredito `suspeita` |
| 5 | `cliente-externo` | 1 | perfil `gentil`; **`known_paths` produziu falso positivo em massa** → nasceu D61 (verificação por conteúdo) |
| 6 | — | — | `planned` (dry-run) |
| 7 | `cliente-externo` | 1 | 99 k observações; resolver da máquina trocou (§6.26); `known_verify` morreu com `re.PatternError` (D63); `whatweb` travou >1 h em SYN-SENT (D64); `ua_gate` mediu 59 hosts (55 negados para todos, 4 só-navegador) |
| 8–9 | — | — | `planned` (dry-run) |
| 10 | `cliente-externo` | 2 | 1 bloco: **gate de TCP reprovava por dois bugs** (D70: controle ignorado + falso negativo no dry-run) |
| 11 | `cliente-externo` | 2 | **validação real da varredura por bloco**: 1 bloco = 30 hosts × 241 portas em **24 s**; gate OK (3 controles) |
| 12–13 | — | — | `planned` (dry-run) |
| 14 | `tier2-validacao` (recorte /25) | 2 | 4 blocos em ~104 s; **7 serviços** achados, `-sV` identificou **F5 BIG-IP**; achados: `53/tcp`, `5060/sip` |
| 15 | — | — | `planned` (dry-run) |
| 16 | `cliente-externo` | 2 | **primeira fatia real**: 200 blocos, 6.000 endereços, 1.446.000 sondagens em 2 h 52 min → **35 portas abertas** (443×13, 80×11, 179×3, 53×2, 445, 990, 5060, 5684, 162, 70); 637 `closed` (liveness); 1.843 blocos pendentes |
| 17 | `cliente-externo` | 1 | **medição do rendimento do PTR** (D75): 355 endereços → 28 nomes, 25 confirmados por ida e volta, **1 novo e 0 em escopo** |
| 18 | — | — | `planned` (dry-run) |
| 19 | `cliente-externo` | 1 | PTR modo `declared`: 2.032 endereços (8 blocos) → 12 nomes, 8 confirmados, **0 promovidos** |
| 20 | `cliente-externo` | 2 | tentativa de `nuclei findings` (lote inteiro, 1.865 alvos): morto pelo timeout — base para o desenho de recorte |
| 21 | `cliente-externo` | 2 | **nuclei modo `produto` validado**: 29 alvos, 3 findings info (Azure Default Page, Apache Detect ×2), 54 produtos detectados, 50 sem workflow, 4 workflows casados |
| 22 | — | — | `planned` (dry-run do recorte) |
| 23 | `recorte-web` | 2 | **nuclei modo `findings`** em 23 endpoints do `/24` com mais HTTP confirmado: **0 achados** em critical/high/medium (controle positivo em `info` achou `cookies-without-secure`/`without-httponly`); revelou o bug da janela de reuso (D77) |
| 24 | `recorte-web` | 2 | **nuclei `findings` completo** (política `info,low` incluída, fix D77): 36/36 alvos medidos (0 pulados), **26 achados** em 7 endpoints — todos `info`: `missing-cookie-samesite-strict` (6), `http-missing-security-headers` (2), `missing-sri` (1), **`swagger-api` (1 endpoint de API)**. Audit marcou `não julgada` pela mudança de política (D59 funcionando). ~32 min |
| 25–28 | — | — | validação/iteração dos coletores novos (`dnssec_walk`, recortes) |
| 26/27 | `cliente-externo` | 1 | `dnssec_walk`: zona usa **`black_lies`** (Route53 sintetiza cobertura mínima) → **não enumerável**; antes disso, 2 bugs pegos no caminho (NS gravado em `host:`, não `domain:`) |
| 29 | `cliente-externo` | 1 | `wayback` (`gau`) com teto de 500: **500 URLs, 33 nomes, 468 caminhos**; `dnsx` resolveu os 33 na MESMA rodada; 152.753 de excedente (quase tudo duplicata → daí o dedup antes do teto) |
| 30 | `cliente-externo` | 1 | 2ª chamada ao arquivo devolveu **0 URL** (API de terceiro fora do ar) — e o audit **não** pegou na hora; correção no piso de entrada do audit fez a rodada virar `colapsada` (ver §10.3 item 13) |

> Escopos (arquivos fora do versionamento): o escopo do cliente (`cliente-externo`,
> faixa /16, ROE `APROVACAO-CISO-POR-EMAIL-2026-10-10` — **placeholder, ver §10.2**),
> `scope-tier2.json` (recorte `/25` para validação de tier 2, não usar para relatório) e o
> recorte de hosts com HTTP confirmado num `/24` (só para validação focada — não usar para
> relatório geral). Nomes reais de arquivos/escopos do cliente não vêm para cá.
> Rodadas 7+ saem deste WSL (vantage `host:khabookg15`) e registram o resolver usado: ele **mudou**
> no meio da sessão, o padrão do §6.26.
> Comandos de retomada: `asm scan --resume N --only <passo>` reexecuta só o que falta.

## 9. Achados (onde estão — e por que não ficam aqui)

Os achados detalhados do cliente (host → IP interno, CNAME dangling, nomes internos
revelados) ficam **apenas** em `reports/run-0005..0007.md`, em `data/asm.sqlite3` e nos
exports — todos fora do versionamento, por serem material sensível.

Resumo por categoria (detalhe nos relatórios das rodadas 5–7):
- **IP interno exposto em DNS público** — 23 hosts em faixa RFC1918 (10.x, 172.16/172.18),
  incluindo nomes de VPN, workflow e acesso interno. **Achado de maior prioridade.**
- **CNAME dangling para recurso de nuvem** — distribuições CloudFront e endpoint VMware
  Horizon sem resolução: candidatos a *subdomain takeover* (exige confirmar se o recurso
  ainda existe na conta do provedor).
- **Topologia interna revelada em CNAME público** — nomes que expõem site/ambiente/camada
  (`*-dmz-*`, `*.gte.*`, `*.gti.*`, `*.net.*`).
- **Postura de e-mail** — `_dmarc` em `p=quarantine` (não `reject`); SPF no apex presente.
- **CAA quase ausente** — 1 host de 1.697 publica CAA.
- **Inventário de terceiros** — AWS ELB, Azure App Service, Salesforce, SAP BTP,
  CloudFront, Lync: define o que **não** pode entrar em tier 2.
- **Higiene** — ~773 nomes sem resolução (padrão de reversão de IP), tokens de
  verificação de domínio de serviços possivelmente descontinuados.
- **Atribuição de serviço/SO (rodada 16)** — 312 de 1693 hosts classificados: **101 nomes de
  homologação/teste**, 76 CMS/site, 26 API, **23 CI/CD**, **18 VPN/acesso remoto**, 17
  intranet/portal, 9 DNS, 9 transferência de arquivo, 7 webmail, 4 painel, 1 observabilidade;
  **25 com borda** (CloudFront 9, F5 BIG-IP 5, ELB 4, Cloudflare 2, Azure App Service 2, S3 2,
  Azure App Gateway 1); `os`/`app_server` só 9/2 porque WAF/CDN **mascara a origem**.
  Confiança: high 35, medium 196, low 96 — `service_kind` é inferência por nome
  (priorização de fila, não afirmação).
- **Tier 2 (rodada 16)** — 343 IPs varridos (CONNECT, 1000 portas, ~250 portas/s) em 234 s:
  **8 serviços abertos em 7 IPs** — `443/tcp` em 6, `80/tcp` em 1 e **`53/tcp` em um host do
  escopo** (porta de DNS exposta em TCP, na faixa de e-mail do próprio
  SPF) → aparece em "Portas sensíveis". O nmap identificou `https` em 1 e `tcpwrapped` em 3
  (assinatura de WAF/F5 exigindo SNI). Dos 744 IPs observados, **401 ficaram fora dos CIDRs
  declarados** — 54% do footprint é AWS/CloudFront e não se varre por IP.
- **Etapa 3 (rodada 9)** — 181 hosts com resposta HTTP (2xx 28 · 3xx 100 · 4xx 50 · 5xx 3);
  servidores F5 BigIP 31 e AWS ELB 30; tecnologias AWS/F5/CloudFront/S3/Dynatrace/Power BI/
  OutSystems; **63 certificados avaliados** com **3 expirando em até 30 dias** (um em 7 dias)
  e 29 em 90 dias; emissores GeoTrust 21, Amazon ACM 25, Let's Encrypt 8; **17 nomes de
  terceiros em SAN** (domínios do grupo do cliente — não listados em arquivo versionado) —
  mapa de expansão de escopo, decisão humana.
- **Distribuição por provedor/ASN** (rodada 7): 66,2% em ASN próprio do cliente, 13,1% AWS, 4,2% Google Cloud, 3,2% Azure, 2,5% IP interno, 5,6% não
  classificado (faixas `200.x`/`201.x` brasileiras — ver §10.4). Isso define o que pode e
  o que NÃO pode entrar em tier 2.
- **Nuclei `findings` (rodada 24, recorte do `/24` com mais HTTP)** — 26 achados em 7
  endpoints, todos `info` (nenhum `critical`/`high`/`medium`): cookie sem `SameSite=Strict`
  (6 hosts), headers de segurança ausentes (2), `missing-sri` (1) e **API Swagger pública**
  (1 endpoint de API). Achado de política, não de severidade: só apareceu porque
  a severidade foi ampliada para incluir `info` — serve de régua para decidir o que é
  “higiene” e o que merece fila de análise.

> Ao retomar: **não** copie esses hostnames para arquivos versionados nem para o chat de
> outra sessão além do necessário.

---

## 10. Pendências

**Priorização 2026-12-16 (eixo ASM contínuo — D84), por camadas:**
- **A. Dados comparáveis por rodada:** ✅ **fechar o ciclo de descoberta na MESMA
  rodada** implementado (D85: fase `dnsx_close`/`httpx_close`/`tlsx_close`, seleção de
  SAN por rodada, sementes por `(host, porta)`, porta do serviço vinda do label).
  ✅ **fila justa por aplicação** implementada (D86: uma invocação do katana por semente
  `(host, porta)`, orçamento da etapa repartido igualmente, retomada por aplicação,
  apps não iniciadas contadas em `endpoint_seeds_not_attempted`).
  **Falta:** a avaliação da primeira passada horizontal de portas comuns seguida de
  aprofundamento por evidência.
- **B. Continuidade:** cadência recorrente (cron/systemd) com **vantage fixo** validado;
  janela de reuso coerente com a cadência (D68); retenção/poda do banco.
- **C. Inteligência:** digest de mudanças acionável (alertas: nome novo COM DNS, porta
  nova, TLS expirando…) separado do churn; **report executivo via LLM em cima do digest**.

**Priorização proposta em 2026-11-03 (detalhamento dos itens de A):** fechar o ciclo de descoberta por rodada para
SAN, PTR, DNSSEC e URLs em escopo; corrigir a seleção de SAN que usa existência global
da entidade; preservar serviços web por `(host, porta, protocolo)`; adicionar fila justa
por aplicação, retomável e auditável; avaliar varredura horizontal de portas comuns
seguida de aprofundamento por evidência, sem interpretar silêncio como host ausente.
Medir custo e ganho por fonte/etapa, detectar armadilhas de crawl e registrar pendências;
avaliar `-jc` separadamente de `-jsl` no Katana instalado. O timeout do Nmap sweep é
aplicado a **cada invocação de bloco**, não é um limite total para toda a etapa.

**Cobertura ainda condicionada:** timeouts e taxas podem interromper ou prolongar a
coleta; em particular o Nmap tem timeout por host e `full` num `/16` representa mais
de quatro bilhões de combinações IP/porta. Verificar pendências e estado das etapas antes
de interpretar cobertura. Nuclei continua no modo `produto`, não `findings`; TLS testa
443 e portas HTTPS descobertas, não toda porta aberta; AXFR continua opt-in. Disponibilidade
e credenciais também limitam fontes passivas. Crawl e sitemaps podem gerar URLs sem fim;
os prazos são necessários e uma interrupção deve ser tratada como medição parcial.

**IPv6 adiado pelo operador.** A prioridade é maximizar a descoberta IPv4, sem tetos
de hosts ou URLs no Wayback, e manter explícitos eventuais timeouts e fontes incompletas.

**Após o recorte:** coletor gowitness permanece pendente: é preciso isolar efetivamente
requisições do navegador antes de habilitá-lo. A rodada 33 não valida a camada web,
Wayback ou Nuclei. Faixas grandes ainda são expandidas em memória e IPv6 não é varrido
por `nmap_sweep`; não presumir que qualquer tamanho caiba nos recursos disponíveis.
Em histórico antigo, não há marcador confiável para distinguir todas as rodadas
parciais já concluídas; a proteção explícita passa a valer para novas rodadas.

**Atualização 2026-11-02:** confirmar referência oficial da ROE e o ponto de saída
externo antes da rodada completa. Screenshots com gowitness ainda não implementados:
Chrome pode buscar recursos ou redirecionar fora do escopo; é preciso contenção de
rede comprovada e testes antes da integração. A otimização de parada antecipada do
Wayback permanece em avaliação: parar ao alcançar o teto impede contar o excedente
exato, exigido pela política de cobertura atual. Integração com LLM explicitamente
adiada pelo usuário. A seção 0-bis contém itens históricos de severidade/Wayback/DNSSEC
já resolvidos nas seções posteriores e não deve ser lida como lista atual de tarefas.

### 10.1 Pedido do usuário — ENTREGUE (percentual por provedor/ASN)
> Pedido: *"o relatório precisa mostrar o percentual de hosts que temos por
> provedor/ASN: quantos apontam para IP interno, quantos para AWS, quantos Azure..."*

**Implementado** nesta sessão: `asm/providers.py`, `asm/annotate.py`, `asm/fetchdata.py`,
seção **"Distribuição por provedor / ASN"** no relatório (com denominador explícito,
% por provedor, tabela de método e tabela de organizações/ASN), comandos `asm annotate`
e `asm fetch-ranges`. Ver §2, §5 (D12–D14) e §6.12–6.15.

Próximo pedido do usuário: **aguardando** (provável continuação de ajustes no relatório).
Lembretes para qualquer mudança no relatório:
- é view pura do banco → **não precisa recoletar**; regenere com
  `python -m asm report --run 7 --from 6 --out x.md` (§6.6);
- ordem atual das seções: cabeçalho/metadados → Resumo → Mudanças observadas (novos com/
  sem evidência, desaparecidos, atributos alterados) → Cobertura e proveniência →
  **Distribuição por provedor / ASN** → Wildcard DNS → Ativos por domínio-raiz →
  Registros DNS → **⚠ Endereçamento interno exposto** → Ativos sem resolução DNS →
  Ativos excluídos → Apêndice;
- parâmetros: `max_rows` (default 200), `max_diff_rows` (100), `diff_from`;
- toda seção deve continuar reconferível por SQL; adicione teste em `tests/test_e2e.py`
  (`test_report_and_selfcontained_export`) para cada seção nova.

### 10.2 Bloqueios que dependem do usuário
- **Referência oficial da ROE** (hoje `APROVACAO-CISO-POR-EMAIL-2026-10-10` é placeholder).
- Confirmar se o `dnsx` deve usar o resolver corporativo ou um recursivo dedicado.
- **Autorizar (ou não) a identificação por script NSE** (`smb-os-discovery`, `smb2-security-mode`)
  para fechar casos como o `203.0.113.166:445` — hoje o pipeline não faz NSE nenhum.
- **Vantage**: 667 endereços públicos não completam TCP daqui; decidir se haverá segundo ponto
  de medição (D25) antes de tratar isso como "superfície ausente".

### 10.3 Pendências da última sessão (em ordem de valor)
1. **~~Varredura por bloco: 1.843 blocos pendentes~~** → 200 feitos na rodada 16
   (0 portas abertas nesta fatia); restam **1.643 blocos**. Comando de retomada:
   `asm scan --resume 16 --only nmap_sweep,nmap --set nmap_sweep_max_blocks=200`.
   **BLOQUEADO em 2026-10-15:** o **gate de TCP reprovou** — os 3 controles do
   `port_scan_control` não respondem mais (timeout de 6 s), enquanto o egress geral está ok
   (1.1.1.1 e Google abrem em 0,03 s). Testei 10 serviços antes abertos do parque: **todos**
   dão timeout. Ou seja, a varredura está certa em recusar (§6.24/D19) — sem controle vivo
   ela reportaria "nenhuma porta aberta" como fato. **Pendente do usuário:** confirmar se a
   rede mudou de rota, se o IP de origem foi bloqueado, ou se os serviços migraram.
2. **~~Endurecer o resolver~~** → implementado: `allow_public_dns_resolvers` default False +
   `--allow-public-resolvers` na CLI; gate de DNS reprova e coletores DNS pulam o passo se
   nenhum resolver configurado e flag ausente (D76).
3. **~~Medir o modo `ptr_lookup_mode=declared`~~** → rodada 19: 2.032 endereços em 8 blocos →
   12 nomes, 8 confirmados, **0 promovidos**. Conclusão: PTR reverso não é fonte de nome novo
   neste parque (D75 confirmado).
4. **Segunda passada `ampliado`** (`ports@v1`) só nos blocos com achado → **destravada** por
   D80 (antes ela pularia os 400 blocos já marcados e diria "nenhuma porta nova"). Depende de
   um controle de TCP vivo (item 1).
5. **~~Ruído de múltiplas invocações~~** → ✅ feito (D81): `Store.tool_runs_aggregated()` dá
   **uma linha por etapa** ao relatório e ao audit (entradas/saídas somadas, status do pior
   caso) e as consultas de histórico do audit somam por rodada. Medido na rodada 16: a tabela
   de proveniência caiu de **410 linhas de `nmap_sweep` para 1**. Junto: `nmap` voltou a
   `step=nmap` (o `step=nmap_<porta>` quebrava o mapa etapa→coletor do audit, que nunca
   julgava o passo).
6. **`known_verify`: 57 `indeterminado`** na rodada 5 (`/login` 13, `/trace.axd` 7) — decidir se
   endurece a assinatura ou se "não sei" fica como está.
7. **~~`nuclei` (`produto`)~~** → validado na rodada 21: 29 alvos, 130 observações, 3 findings (Microsoft Azure Default Page, Apache Detection ×2), 54 produtos detectados, 50 sem workflow, 4 workflows casados (apache, azure, bigip, centos). Correções no caminho: CWD do subprocesso = nuclei-templates + techs herdam de host para endpoint (eram entity_key incompatíveis).
7b. **~~`nuclei` (`findings`)~~** → **concluído**. Rodada 23 (só `critical/high/medium`): 0 achados, mas o controle em `info` provou que o mecanismo casa. **Severidade ampliada para `critical,high,medium,low,info`** (decisão do operador). Rodada 24 (recorte do `/24`, política nova, fix D77): **36/36 alvos, 0 pulados, 26 achados em 7 endpoints** — `missing-cookie-samesite-strict` (6), `http-missing-security-headers` (2), `missing-sri` (1), **`swagger-api`** (1 endpoint de API); todos `info`. Custo: 1.187 templates, ~32 min para 36 alvos, ~33 rps. **O que falta decidir:** se `info` deve entrar no relatório com destaque (hoje achado de baixo risco pode virar ruído se misturado) e se um achado `info` de API pública (swagger) merece tratamento próprio.
8. **~~CMDB/ativos órfãos~~ REMOVIDO**: este projeto é um ASM **externo**, puro — scaneia da Internet para dentro, sem acesso à rede corporativa e sem CMDB.
9. **~~Documentar arquitetura de tiers 0–3 no produto~~** → ✅ feito: seção **"Tiers"** no `README.md` (tabela 0–3, por que tier 3 não vem habilitado, guardrails) + `§1.2`/`§7` do `AGENTS.md`.
10. **~~DNSSEC NSEC walking~~** → ✅ feito (D79): coletor `dnssec_walk` (`dig +norecurse`, tier 1). Medido na zona do parque: **`black_lies`** (Route53 sintetiza cobertura mínima — `next` = `\000.`), ou seja, **a zona não é enumerável**. Classifica `sem_dnssec`/`nsec3`/`black_lies`/`nsec`; anda a corrente só quando é NSEC de verdade. 7 testes.
11. **~~Wayback Machine / Web Archive~~** → ✅ feito (D78): coletor `wayback` (`gau`, tier 0), roda **antes do `dnsx`** (nome novo é resolvido na mesma rodada) e marca caminho como `historico=sim`. Medido no parque (200/500 URLs, teto explícito): o arquivo emite **centenas de milhares** de linhas (152.753 só de excedente na 1ª medição, quase tudo duplicata — daí o dedup antes do teto). 7 testes.
12. **`gau` emite muito mais do que se guarda**: com teto, o processo continua até o fim (o teto limita o que é GRAVADO). Avaliar encerrar a leitura quando o teto bate (o `Runner` hoje só tem prazo e watchdog de progresso). Só importa em domínio grande com teto explícito.
13. **Fonte passiva muda de humor entre chamadas** (medido: `gau` deu 153 k linhas numa rodada e **0** na seguinte, exit 0 nas duas). O `audit` **não** pegava — a régua exigia `input_count >= audit_min_inputs` (20) e o `wayback` mede 1 domínio. Corrigido: o piso de entrada passou a ser relativo (`min(min_inputs, entrada_atual)`) — comparar 1 com 1 é comparável. Agora a rodada 30 sai `colapsada` (0 contra 153.253). Regra geral que isto confirma: **etapa que pode ficar muda precisa de régua que funcione com a entrada dela**, senão o silêncio passa como "nada existe".
14. **~~`nmap` falhava sem fila pendente~~** → corrigido (§6.31): `_pendentes` só era
   atribuído quando havia pendente e era lido sempre — a etapa saía `error` no caso comum.
   Teste que falha antes do fix.

### 10.4 Dívidas técnicas conhecidas
- **Azure ServiceTags**: `https://aka.ms/ServiceTags_Public` devolve HTML, não JSON (as
  faixas têm data no nome). Baixar manualmente e salvar como
  `data/provider_ranges/azure-servicetags.json` (o loader já entende o formato).
  Azure hoje entra por CNAME e por ASN 8075 (MICROSOFT-CORP) — cobertura parcial.
- **Faixas não classificadas** na rodada 7: 5,6% dos hosts (51 hosts) em faixas
  brasileiras sem registro na base de ASN local. Ação: confirmar dono no RIR
  (whois do LACNIC/AFRINIC/RIPE/ARIN) e, se pertencer ao escopo, adicionar em
  `data/provider_ranges/proprio.txt` (`cidr<TAB><nome>`).
- Base de ASN/faixas fica velha: rodar `asm fetch-ranges` periodicamente (ex.: mensal).
- `asnmap` devolveu só banner neste sandbox; `dnsx -asn` falha em silêncio (§6.12) —
  usar só a base local.
- `no_answer` não distingue NXDOMAIN de NODATA de timeout (declarado no apêndice do relatório).
- `Store` faz um `INSERT`/`UPDATE` por observação; escalou bem até ~102 k obs/rodada, mas
  não foi medido acima disso.
- Nenhum teste de integração com as ferramentas **reais** (por desenho: offline).
- `Attribute_history` tem ~106 k linhas; se crescer muito, avaliar expurgo ou índice extra.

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
5. `AGENTS.md` atualizado (§2, §8, §10, §12).

---

## 12. Log de decisões e sessões

**2026-12-16 — hook pre-commit de leak + identidade vinculada + poda do histórico
antigo:** hook versionado `scripts/hooks/pre-commit` (habilitar num clone:
`git config core.hooksPath scripts/hooks`): varre o conteúdo **staged** com gitleaks
usando o config local (gitignored); sem config/gitleaks na máquina, avisa e deixa
passar (não quebra commit alheio). Teste do gate: arquivo com nome do cliente + IP
da faixa declarada → 2 achados e **commit bloqueado** (exit 1); sem leak, passa.
Identidade do commit vinculada ao GitHub (config repo-local: `KhaoticMind` + e-mail
noreply da conta); o commit inicial único foi emendado (`--reset-author`) e
re-publicado com `--force-with-lease`. O histórico antigo (66 commits, incluindo
refs pré-sanitização e um IP real em mensagem de commit) foi **podado do disco**
(`git reflog expire --expire=now --all` + `git gc --prune=now`) — a narrativa fica
neste §12; o remote só recebeu o commit único limpo.

**2026-12-16 — preparação para publicação no GitHub (gate de leak + histórico novo):**
operador decidiu publicar o projeto. O **histórico git antigo contém identificação do
cliente** (verificado com gitleaks + regras custom: 12 commits, 122 achados — nome e
faixa de IP do escopo; uma **mensagem de commit** também traz um IP real, e mensagens
não são varridas por arquivo), então a publicação usa **histórico novo**: commit
inicial único a partir da árvore atual, publicado em `github.com/KhaoticMind/auto_asm`
(público, MIT). Gate instalado: gitleaks
(`~/.local/bin`) com `.gitleaks.toml` local — **gitignored de propósito**, porque o
arquivo contém a identificação que ele procura; regras `cliente-identificacao` (nome
do cliente, case-insensitive) e `faixa-ip-cliente` (faixa /16 declarada no escopo e
sub-redes), estendendo as regras default. Scans da sessão: árvore versionada tinha 1
leak — a própria nota de sanitização do §12 nomeava o cliente (corrigida nesta
sessão); `data/` local tem achados de regras default (parâmetros de URL na evidência
bruta — local por desenho, gitignored, nunca publicado). LICENSE **MIT** criada +
seção no README. Mudanças da sessão são só de docs/config-exemplo: suíte inalterada
(**356 verdes**).

**2026-12-16 — publicação no GitHub: valores de configuração em inglês (sem alias pt-BR):**
decisão do usuário (intenções declaradas: publicar o projeto; escopo "todos os modos";
compatibilidade "só inglês" — os valores pt-BR são SUBSTITUÍDOS, não aceitos como alias).
Renomeações: `endpoint_queue_mode` `justa`/`sequencial` → **`fair`/`sequential`** (D86);
`nuclei_mode` `produto` → **`product`** (D56); `speed_profile` `gentil`/`agressivo`/`longa`
→ **`gentle`/`aggressive`/`long`** (D43). Configs antigas com os valores pt-BR passam a
falhar na validação com erro listando os valores válidos (direção segura: erro na entrada,
não medição silenciosa). Efeitos colaterais corretos: (a) a janela de reuso do nuclei
(D77/D80) compara a política REGISTRADA — rodadas antigas gravaram `nuclei_mode=produto`,
então a primeira rodada nova NÃO reusa os marcadores sob a política renomeada (re-media,
não pula em silêncio); (b) o audit (D43) só compara histórico de perfil igual — rodadas
gravadas sob `gentil` não são régua de `gentle` (idem, direção segura); (c) `endpoint_queue`
gravado nas rodadas passa a ser `fair`/`sequential`. Strings de usuário continuam pt-BR
(D9): o que mudou são os VALORES de config, não a interface. Catálogos de dados
(`known_groups` = `exposicao,...`) ficam em pt-BR de propósito — são catálogo curado
versionado (`known@v1`), não modo. Ajustes: `asm/speed.py` (chaves de PROFILES),
`asm/config.py` (defaults + validação + EXAMPLE_CONFIG — que também ganhou
`endpoint_queue_mode`, que faltava), `katana.py` (`QUEUE_MODES`, dispatch, `_run_fair`),
`nuclei.py` (`MODES` + comparações + logs "modo product"), `cli.py` (exemplos de `--set`),
`report.py` (default exibido), `config.example.json`, README, testes
(`test_endpoint_queue`/`test_endpoints`/`test_nuclei`/`test_reuse_policy`/`test_speed`/
`test_audit`). Suíte: **356 verdes**.

**2026-12-16 — camada A do D84: fila justa por aplicação no crawl (D86):** o passo
`endpoints` (katana) deixou de ser uma invocação única com todas as sementes (o
eskalonador do katana decidia a ordem — um host com muitos links dominava o orçamento e a
fila enviesada multiplica o não-determinismo do D39). Agora `endpoint_queue_mode=justa`
(default) agenda **uma invocação por aplicação** (semente `(host, porta)`, D85), em ordem
determinística, com `_fatia_de_orcamento(restante, faltam)` recompute a cada agendamento:
o orçamento da etapa (`endpoint_step_timeout_s`) é repartido igualmente e o que uma app não
usa volta pro pool. O total não muda — divisão do que já existe, não teto novo (D49/D53;
piso de 1 s é sanidade de agendamento). Apps não iniciadas por orçamento esgotado são
contadas (`endpoint_seeds_not_attempted`) e reportadas, nunca sumidas (D29). Retomada
(`--resume`) virou **por aplicação**: o marcador `endpoint_seed_measured` carrega a semente
(não o host), app completa não é refeita, app cortada pelo timeout não ganha marcador (é
refeita inteira) mas o parcial já observado é aproveitado (D47). Medição por invocação
(`_hosts_chamada`): o mesmo host com dois serviços web não herda medição entre apps.
`sequencial` mantém o comportamento antigo; o modo vai em `endpoint_policy` (D59: troca é
mudança de desenho, não queda). Ajustes colaterais: `extra_observations` unificou a unidade
em semente (app) nos dois modos e a cobertura da retomada passou a ser a união das passadas;
relatório mostra fila + apps além do orçamento; `_ajustar_saida` dos testes de audit virou
ciente de distribuição (soma por etapa, D81). 11 testes novos (`test_endpoint_queue.py`) +
ajustes em `test_endpoints`/`test_audit`; suíte: **356 verdes**. Pendente da camada A:
avaliação da primeira passada horizontal de portas.

**2026-12-16 — camada A do D84: fechamento do ciclo de descoberta (D85):** implementada
a fase `_close_discovery` no pipeline (laço limitado `dnsx_close` → `httpx_close` +
`tlsx_close`, knob `discovery_close_rounds` default 2, excedente contado em
`discovery_close_pendentes`, política registrada sempre). Corrigida a seleção de SAN
(`entity_exists` global → critério por rodada `attribute_seen_in_run`); `discovery_pending`
na fila por fonte tardia (tlsx:san/dnssec_walk/ptr/gau:wayback/katana:*/san_discovered,
sem `dns_status` na rodada); agregados de domínio do dnsx só na passada principal (a de
fechamento não regrava `dns_inputs`/`dns_rcode` com outro conjunto); sementes web por
`(host, porta)` via `http_url` (antes colapsava num valor por host); relatório lê
porta/proto do label do serviço (tabela mostrava `?/tcp` para todos — bug da r. 16).
`httpx`/`tlsx` ganharam `only_targets` (passada de fechamento não re-sonda o que já foi
medido). 10 testes novos (test_discovery_close.py + 2 no e2e + 1 do summary de serviço);
suíte: 345 verdes. Pendente da camada A: fila justa por aplicação (katana) e avaliação
da passada horizontal de portas.

**2026-12-16 — revisão do objetivo do projeto (D84):** usuário reformulou: o objetivo é
a **ferramenta** de ASM com monitoramento contínuo (o cliente é o primeiro deployment,
não o objetivo). Forma confirmada: rodadas do mesmo vantage + alertas de mudança + LLM em
cima da sumarização produzindo report executivo. §1.1 reescrito, D84 registrado, §10
reordenado por camadas (A dados → B continuidade → C inteligência). Só documentação;
nenhuma alteração de código.

**2026-12-16 — validação do relatório da rodada 33:** todos os números conferem contra o
banco (120 observações, 20 entidades, 13 tool_runs ok, snapshot do escopo, PTR e varredura).
Achado: regenerar o relatório dava 22/1/1 no resumo (era 20/0/0) — `run_stats` contava
'entidades presentes' pelo span de ciclo de vida (`first_seen/last_seen` de `entities`,
estado mutável); metadado da rodada 34 (planned) sobre o apex avançou `last_seen_run` e
incluiu duas entidades no resumo da rodada 33, que nunca as observou. Mesma família do
invariante 14. Correção: resumo conta por `run_observations` da rodada (teste que falhava
antes do fix em `tests/test_store.py`). Após o fix o relatório salvo reproduz IDÊNTICO.

**2026-12-15 — commit do trabalho acumulado + higiene de referências:** commitado todo o
acumulado desde o último commit (wayback, dnssec_walk, PTR, reuse policy D80, gates,
runner streaming, import, resolver hardening, fetchdata, scripts, exemplos). Antes, varredura
e remoção de TODA referência ao cliente nos arquivos versionados (regra do cabeçalho):
hostnames reais → `exemplo.com.br`, IPs reais → faixas de documentação (TEST-NET), nomes de
escopo/arquivo → genéricos; nenhuma menção ao cliente e nenhum token/segredo restante
(verificado por varredura). **Efeito colateral deliberado:** as regras de ASN do cliente
saíram de `providers.py` (`ASN_ORG_KEYWORDS`/`PROVIDER_LABELS`) — para classificar a faixa
própria do cliente de novo, declarar em `data/provider_ranges/proprio.txt` (fora do
versionamento). Histórico git antigo AINDA contém as referências (repositório local, sem
remote); limpar histórico exigiria reescrita (`git filter-repo`) — decisão do operador.
Suíte: 334 testes verdes após a sanitização.

**2026-11-03 — avaliação de estratégia:** identificado que cobertura em largura entre
URLs não assegura cobertura equilibrada entre aplicações; proposta fila por serviço,
primeira passada horizontal, tratamento explícito de pendências e propagação incremental
dos ativos recém-descobertos. Varredura apenas de ativos com evidência é compromisso
operacional, não prova de ausência nos demais. Análise; nenhuma política foi alterada.

**2026-11-02 — remoção dos tetos de descoberta:** por preferência do operador,
configuração sem tetos de quantidade; todas as portas TCP, fontes solicitadas e crawl
profundo. Mantidos limites de tempo/taxa e verificações de escopo. Katana desativa
redirects, pois `-cs` sozinho não impede seguir destino externo (verificado localmente).
DNSSEC aceita passos ilimitados com prazo por zona; sitemap é processado em fluxo;
Nmap só conclui bloco se o XML cobrir todos os endereços e portas esperados. Etapas
incompletas passam a manter a rodada parcial. Não executada nova coleta real.
Suíte completa: 334 testes passaram no Debian, sem `ResourceWarning`.

**2026-11-02 — inventário de limites:** conferida configuração operacional; Wayback
e principais limites de quantidade estão sem teto, com exceções Nuclei/Nmap/DNSSEC
acima. Corrigido o limite zero de sitemaps aninhados, o controle de escopo também
em redirects e o limite descompactado de gzip; falhas ficam registradas. Criada
simulação 34, sem coleta. Nenhum limite operacional foi alterado.

**2026-11-02 — esclarecimento:** usuário prioriza descoberta integral possível e não
quer limitar hosts no Wayback para a rodada completa. Confirmados `wayback_max_hosts=0`
e `wayback_max_urls=0` nas configurações operacional e do recorte; IPv6 fica para depois.

**2026-11-02 — recorte autorizado e reparo:** política de faixa inclui os extremos
(CIDR pode ser recorte de rede maior); testes verificam `/24`, `/26`, `/31`, `/32`.
Versão v2 dos marcadores impede reutilizar cobertura incompleta histórica e exige
mesmo escopo e vantage. Introduzida âncora `ipnet:` para rodadas só-CIDR. O histórico
encerra apenas valores cujo último escopo e definição coincidem e não fecha ausências em rodadas
parciais; replay respeita `history_coverage=partial`. Corrigida fuga de conexões CLI
com fechamento garantido em sucesso/erro. Rodada 33 e backup/reparo descritos em §8.

**2026-11-02 — preparação Debian:** migração de WSL para Debian 13.7 nativo;
instalados nmap, whatweb, Go, Chromium, pdtm, ferramentas ProjectDiscovery, gau e
gowitness. Corrigido instalador (`sudo env`, PATH, opção atual `pdtm -silent`,
verificação sem Go). Download oficial dinâmico de Azure ServiceTags validado; três
controles TCP responderam. Relatório Nuclei separa informativos e registra vínculo
template/severidade nas próximas coletas. Nenhuma coleta completa foi iniciada.

| Data | Sessão | O que aconteceu |
|---|---|---|
| 2026-10-10 | 1 | Concepção e debate da ideia (ASM autocontido, SQLite por rodada, LLM). Análise de ferramentas existentes (BBOT, reNgine, Osmedeus, reconFTW, SpiderFoot). Crítica: banco-por-rodada é erro; o difícil é modelo de dados, escopo e falso-positivo. |
| 2026-10-10 | 1 | Implementados passos 1 e 2: schema, `Store` SCD2, `Runner` com proveniência, coletores subfinder/wildcard/dnsx, normalização, diff, relatório, export, CLI. 27 testes. Corrigidos 3 bugs achados pelo próprio teste (diff multivalorado, exclusão persistente, `has_subdomain` ruidoso). |
| 2026-10-10 | 1 | Rodada real 1–3 em `example.com`: descoberta do **resolver bloqueado** (§6.1), **churn de fonte passiva** (§6.2), 13% de ruído residual. Implementados: resolver do sistema, gate de saúde (§D5/D6), `subfinder_exclude_sources`, diff priorizado por evidência (D7), migração 0002 (snapshot de autorização), detecção de IP interno, correções §6.4–§6.9. 35 testes. |
| 2026-10-10 | 1 | Rodadas 4–7 no escopo do cliente, autorizadas por e-mail do CISO (tier 1, sem portscan). Achados em §9. **Usuário pediu pausa antes do passo 3**: primeiro as alterações no relatório (§10.1) e a criação deste arquivo. |
| 2026-10-10 | 1 | **Pedido: percentual por provedor/ASN.** Implementados `providers.py` (classificação offline: interno → CNAME → CDN → ASN → faixa publicada), `annotate.py` (derivação sobre o banco), `fetchdata.py` (`asm fetch-ranges`), comando `asm annotate`, seção nova no relatório. Bases baixadas: AWS 2,6 MB, GCP 113 KB, Cloudflare 505 B, ASN 6,7 MB gz (Azure manual). Rodadas 5–7 anotadas retroativamente em 11 s. Descobertas: `dnsx -asn` falha em silêncio (§6.12); `-cdn` funciona offline e revela que o apex está atrás de CDN Google (§6.15); documentação ≠ interno (§6.13). 58 testes. |
| 2026-10-12 | 1 | **Fontes do subfinder viram fato da rodada (D57) e correção do enquadramento de D27 (D27b).** `subfinder_provedores_com_chave` (nomes, nunca valores) + `-pc` quando configurado; chave fica fora de `argv` e da evidência (teste garante que o valor não aparece no banco). Medição que motivou: das 40 fontes default, ~30 exigem chave e não temos nenhuma; só 10 podiam responder e ~95% dos subdomínios vieram de `crtname`. 4 testes novos (215 no total). |
| 2026-10-13 | 1 | **DNS reverso como fonte de nome, com ida e volta (D72-D75).** PTR entrou como **fonte** (não caso especial): fato do `ip:` com procedência (zona reversa via SOA + resolver), veredito de ida e volta, promoção a ativo como política explícita (default desligado), modo `observed|declared` (enriquecimento x descoberta, com bloco/retomada/janela) e AXFR como opt-in separado com a recusa registrada. Tier corrigido para **1** (estava 0 — rodaria sem `authorization_ref`). Medição real da fonte (rodada 17): 355 endereços, 28 nomes, **25 confirmados, 1 novo, 0 novo em escopo → nenhum nome novo útil**; 2 reversos mortos. Instrumento genérico de rendimento de fonte incluído na cobertura. Bug de fundo achado no caminho: o fake de dnsx detectava modo por presença de flag, e `-soa` também é um TIPO do passo de DNS — o fake passou a servir "modo SOA" vazio e o E2E pegou na hora (detecção agora é por CONJUNTO de tipos). 15 testes novos (276 no total). |
| 2026-10-13 | 1 | **`naabu` aposentado (D71) e os cinco ajustes aprovados.** Na ordem: `nmap` de serviço alinhado ao que medimos (`-T3`, `--max-retries 3`, `--host-timeout 300s` — era `-T4/1/60s`); gate de TCP reescrito por **socket** (independente de ferramenta); `nmap` passou a depender do `nmap_sweep`; `naabu`/`naabu_discover` e os knobs `naabu_*`/`ip_scan_*` removidos (config do operador inclusive); `scan_coverage` e o bloco de cobertura antigos removidos do relatório. Medição que decidiu: varredura rasa em `/24` — naabu 5 s sem achado, nmap 16 s com 1 `conn-refused` (host vivo), e no perfil real (241 portas) nmap 24 s contra ≥300 s do naabu. 254 testes verdes. |
| 2026-10-13 | 1 | **Validação real da varredura (rodada 11) e dois bugs de gate (D70).** Um bloco `/27` = **24 s** (30 hosts × 241 portas = 7.230 sondagens, ~300 probes/s) com `-T3`, tudo `filtered` num bloco /27 → estimativa do `/16` em 2.048 blocos ≈ **13,6 h**. Antes disso, o gate reprovava duas vezes por motivos falsos (dry-run executando nada e `targets()` ignorando o controle) — o segundo abortaria **toda** varredura de porta. Também: o resolver da máquina mudou no meio da sessão, o padrão do §6.26 — vale saber que a rodada registra o resolver usado. |
| 2026-10-13 | 1 | **Varredura por bloco implementada (D67-D69) e os XML do operador avaliados.** Os 108 XML existentes mostraram `--privileged` + `type="syn"`: **5,9 milhões de portas `filtered` e 6 abertas** em 27.389 endereços — o SYN cru não volta neste WSL2, e `-Pn` marcou todo mundo como `up` (artefato). Medição que definiu o desenho: nmap agressivo acha MENOS que o conservador (5 x 15 portas), `--max-retries 1` transforma SYN derrubado em falso negativo, e `connect` direto confirmou portas que o nmap chamou de `filtered`. Implementado: `ports@v1` (core/moderno/ampliado), passo `nmap_sweep` (`-sT -T3 --reason`, bloco `/27`, uma invocação por bloco, retomada + janela de reuso, observados primeiro), seção no relatório, `.gitignore` para `nmap_*.xml` (36 MB com IP interno estavam a um `git add` de entrar). 12 testes novos (254 no total). |
| 2026-10-13 | 1 | **Rodada 7 (tier 1, perfil gentil, 3 h 20 min) e três correções que ela revelou.** (a) `known_verify` morreu inteiro com `re.PatternError` (3 assinaturas com `(?m)` inline no meio da alternação) → D63; (b) `whatweb` travou >1 h com 4 threads em SYN-SENT para um IP do escopo e foi solto por mim → **watchdog de progresso** (D64), o que também explica o corte do `whatweb` na rodada 5; (c) `ua_gate` passou a cobrir host nunca medido (D65) e a ser re-executável sozinho. Resultados que sobreviveram: `ua_gate` mediu 59 hosts (55 `negado_para_todos`, 4 `restrito_ao_cliente` — um deles **Next.js/Node.js/React**, um **Kestrel/ASP.NET**, um **nginx/1.31.6**, tecnologia invisível ao nosso UA); `known_paths` triou 6.585; auditoria apontou `httpx` suspeita (180 de 910 = 19,8% contra 32,7%). |
| 2026-10-13 | 1 | **Gate de identidade (D62): a recusa é do cliente ou do alvo?** O operador demonstrou com `whatweb -v` que `portal.exemplo.com.br` responde 403 (ALB) ao UA do WhatWeb e 200 (nginx/1.27.5) a um UA de navegador. Medi 4 identidades × 4 hosts: nosso UA passa onde um navegador passa, e em 3 hosts todo mundo é negado (por host, não regra geral). Implementado `ua_gate` (1 req/host negado ou sem resposta): `restrito_ao_cliente` + `flag=ua_restricted` + tecnologia medida atrás do filtro em `ua_gate_tech` separado; `negado_para_todos`; `inalcancavel` (a lição do status por semente: alvo sem linha = não medido). UA entra na régua de política do audit. Seção nova no relatório. 5 testes novos (235 no total). |
| 2026-10-12 | 1 | **Caminho conhecido passa a ser confirmado por conteúdo (D61): `known_verify` + triagem separada.** `known_paths` deixa de afirmar existência (2xx = `known_candidate`, 401/403 = `acesso_bloqueado`, sem controle = `known_indeterminado`) e o passo novo busca só os candidatos (~centenas de requisições, não 10.878) com `-irr`, aplicando 37 assinaturas de conteúdo versionadas (`knownsig@v1`). Também: filtro de plugin de HEADER no whatweb (1.182 de 1.698 linhas de `tech_whatweb` eram `Via-Proxy`/`Strict-Transport-Security`/`X-Frame-Options` — presença de header, não tecnologia) e `tool_timeout_s`/`tls_step_timeout_s` do config do operador para 12 h (era o que cortava `known_paths` e `whatweb` em 1 h). Seção "Caminhos conhecidos (catálogo curado)" no relatório, com evidência por linha. 9 testes novos (230 no total). |
| 2026-10-12 | 1 | **Avaliação da rodada 5** (tier 1, 294 hosts HTTP, 10.878 sondagens de caminho, 2 etapas cortadas em 1 h pelo `tool_timeout_s=3600` do config do operador). Achados: (a) o "colapsada" do `endpoints` era **falso alarme** — política mudou (D59); (b) contadores de etapa estourada **dobravam** (D60); (c) **o passo `known_paths` produz majoritariamente FALSO POSITIVO**: dos 2143 `known_present`, 1289 têm corpo IDÊNTICO ao controle, 209 são de host sem controle medido, e dos 645 "corpo diferente" **5 de 5 verificados ao vivo eram página genérica** (index.html de SPA Angular, página de erro do IIS com 200, corpo vazio). `200`/`403` não é evidência de existência nesse parque: o veredito tem de ser por **assinatura de conteúdo por caminho** (`/.git/HEAD` = `^ref: refs/`; `phpinfo` = `PHP Version`) — **não reportar `known_present` como achado até isso existir**; (d) o controle de soft-404 (D51) pegou **1367 endpoints catch-all** (39% da camada de endpoint) — o número confiável da rodada. |
| 2026-10-12 | 1 | **Nuclei sai da descoberta; entram dois motores de fingerprint (D54/D55/D56).** `whatweb` como segundo motor (`tech_whatweb`, `tech_by`, 1 requisição/alvo, 1849 plugins) e `nuclei_mode=produto` (workflow do produto que os fingerprints detectaram; 12 dos 30 produtos do parque têm workflow — os outros 18 ficam registrados como `nuclei_produtos_sem_workflow`). Medição que justificou: `-tags tech` ≥800 requisições contra UM endpoint sem terminar, e o `tech-detect` do nuclei perdeu WordPress numa página que gritava WordPress. 12 testes novos (210 no total). |
| 2026-10-12 | 1 | **Lista curada de caminhos aprovada e implementada (D52) + orçamento de etapa em 12 h (D53).** 37 caminhos em 5 grupos, catálogo versionado (`known@v1`) com razão escrita por item, procedência `known_by` no endpoint e `known_group`. 401/403 contam como **existe e protegido** (o teste pegou o meu erro de ordem) e o controle de soft-404 impede catch-all de inventar 37 caminhos por host. 6 testes novos (203 no total). |
| 2026-10-12 | 1 | **`ip_scan_max_addresses` também sem teto (decisão do usuário).** A expansão já era bloco a bloco (memória constante por bloco); o que cresce é tempo e tamanho da lista. Acima de 1M de endereços a etapa **avisa** e sugere o perfil `longa` (não recusa). Também respondido onde estão os **orçamentos de tempo** (8 knobs por etapa + por requisição) e proposta a lista curada de caminhos básicos. |
| D78 | **Fonte passiva entra na CAMADA passiva e ANTES do DNS — e o que ela traz é HISTÓRICO, não medição** | o `wayback` (`gau`: Web Archive, Common Crawl) é tier 0: o tráfego vai para o arquivo de terceiro, nunca para o alvo. Duas consequências de desenho: (a) roda logo após o `subfinder`, antes do `dnsx`, para que **nome descoberto seja resolvido na mesma rodada** — senão entraria no diff como "novo ativo sem evidência de DNS", o ruído de §6.2; (b) **caminho** vindo do arquivo recebe `historico=sim` e NÃO afirma existência (`endpoint_http` é que mede). O nome (`host:`) é o achado que interessa: host HTTP puro, sem certificado, é exatamente onde o log de CT é cego. Teto `wayback_max_urls` (0 = sem teto, D49), com dedup por URL ANTES do teto — o arquivo repete a mesma URL por anos e a repetição inflava o contador de truncamento (medido: 152.753 "truncadas" que eram quase todas duplicata). |
| D82 | **O gate de caminho é revalidado DURANTE a etapa longa** | o gate de TCP roda uma vez, no início da rodada. Um sweep full leva **~18 h** (1.648 blocos), e o caminho pode cair no meio — medido em 2026-10-15: o alvo ficou ~2 h inalcançável enquanto o egress geral funcionava. Sem revalidar, tudo o que fosse varrido nesse intervalo viraria `filtered`: a mesma mentira que o gate existe para evitar, só espalhada por horas. Correção: `nmap_sweep_gate_every_blocks` (default 25) revalida o controle periodicamente e, se reprovar, **para a varredura com o parcial preservado** (os blocos feitos ficam marcados; `nmap_sweep_gate_failed` registra o motivo e a retomada continua). O gate é controle **independente** (D70) — por isso pertence ao laço, não só ao preflight. |
| D83 | **A saída bruta vive no ARQUIVO; o runner nunca a materializa** | o runner escreve a saída em fluxo e os lotes são observados durante a execução — trazer o texto de volta era trabalho perdido **e** um risco de OOM: `read_text()` de um crawl de 869 MB pede **7,8 GB** (Python usa 4 bytes/caractere fora do plano básico; medido). Agora `json_lines()` percorre o arquivo linha a linha, o parcial lê só a **cauda** e `stdout_text()` é a leitura explícita de quem precisa do texto inteiro. Efeito prático: o serviço cabe numa VM pequena — antes nem 8 GB garantiam. |
| D84 | **O produto é ASM contínuo: vantage fixo → digest de mudanças → report executivo do LLM** | decisão do usuário (2026-12-16): o objetivo não é a descoberta pontual de um ambiente, é a ferramenta que permite fazer ASM e **monitorá-lo de forma contínua**; o cliente é o primeiro deployment. Três camadas: (1) rodadas recorrentes do MESMO vantage (D25: vantage diferente distorce comparação — o diff já avisa quando cruza); (2) **alertas de mudança** = digest acionável que separa sinal de churn de fonte passiva (D7 já prioriza por evidência de DNS; o digest é a camada que falta); (3) **LLM consome o digest** (não o banco cru) e escreve o report executivo — sem decidir rodadas sozinho. Backlog (§10) reordenado por camadas: dados → continuidade → inteligência. |
| D85 | **O ciclo de descoberta fecha na MESMA rodada** (camada A do D84) | a fila de execução é linear: SAN de certificado (tlsx), caminhada NSEC (dnssec_walk), promoção de PTR e host alcançado pelo crawl (katana) nascem DEPOIS do dnsx — esses nomes ficavam sem resolução/caracterização até a rodada seguinte, e em modo contínuo cada ciclo começava com dado velho. Correção: fase de fechamento no fim da rodada (`_close_discovery`) roda laço limitado de {`dnsx_close` nos pendentes → `httpx_close`+`tlsx_close` nos recém-endereçados}; cert lido na caracterização pode revelar SAN novo → itera (`discovery_close_rounds`, default 2, 0 desliga). A fila é `Store.discovery_pending`: fonte de descoberta **nesta rodada** + sem `dns_status` **nela** — critério POR RODADA, não existência global da entidade (a seleção de SAN antiga usava `entity_exists`, estado mutável: nome conhecido de rodada antiga nunca era re-medido — mesma família do invariante 14/§6.21). Excedente é contado (`discovery_close_pendentes`), nunca sumido; política registrada na rodada (família D59). Junto: semente web por `(host, porta)` — `web_seeds` colapsava scheme/porta num valor por host e o serviço na porta "vencida" sumia da medição em silêncio (o par exato vem do `http_url`); e o relatório passa a ler porta/proto do LABEL do serviço (ninguém grava atributo `port`: a tabela mostrava `?/tcp` para todos — bug da r. 16). |
| D86 | **A fila do crawl é justa por aplicação — quem agenda somos nós, não o katana** (camada A do D84) | o escalonador do katana é dele: numa invocação única com todas as sementes, o host que gera muitos links consome o orçamento e os demais ficam rasos; quando o prazo corta (D53), o que fica de fora é sempre o fim da fila — amostra enviesada, não fatia previsível (D39 já provou o não-determinismo; a fila enviesada o multiplica). Correção: `endpoint_queue_mode=fair` (default) agenda **uma invocação por aplicação** (a semente é `(host, porta)` desde o D85), em ordem determinística, com o orçamento da etapa (`endpoint_step_timeout_s`) **repartido igualmente** entre as apps pendentes — `_fatia_de_orcamento(restante, faltam)` é recomputado a cada agendamento, então o que uma app não usa **volta pro pool**. O total NÃO muda: é divisão do que já existe, não teto novo (D49/D53 — piso de 1 s é sanidade de agendamento, não limite de investigação). Apps não iniciadas por orçamento esgotado são **contadas** (`endpoint_seeds_not_attempted`), nunca sumidas (D29), e reportadas. Retomada (`--resume`) passa a ser **por aplicação** (o marcador `endpoint_seed_measured` carrega a semente, não o host — app completa não é refeita; app cortada pelo timeout não ganha marcador e é refeita inteira, mas o parcial já observado é aproveitado, D47). `sequential` traz o comportamento antigo como saída explícita do operador. O modo vai em `endpoint_policy` (família D59: a troca é mudança de desenho, não queda de rendimento). Medição por invocação (`_hosts_chamada`): o mesmo host com dois serviços web não herda a medição de um app para o outro. Os valores do modo são **inglês** (`fair`/`sequential`) desde a renomeação de publicação; antes eram `justa`/`sequencial`. |
| D81 | **Invocação múltipla NÃO é etapa múltipla** | a varredura por bloco cria uma invocação por bloco: **1.648** numa rodada full. O relatório listava 1.648 linhas e o audit julgava 1.648 "etapas". `Store.tool_runs_aggregated()` passa a devolver **uma linha por etapa** (entradas/saídas/duração somadas, status do **pior caso**), e as consultas de histórico do audit somam por rodada — senão compararia um bloco com o total. A proveniência por invocação continua em `tool_runs`. Junto: o `nmap` usava `step=nmap_<porta>`, o que **quebrava o mapa etapa→coletor** do audit (que então nunca julgava o passo) sem adicionar proveniência (a porta já está no `argv` e em uma linha própria de `tool_runs`) — voltou a ser `step=nmap`. |
| D80 | **A janela de reuso compara a POLÍTICA, não o nome do marcador** | o D77 corrigiu o `nuclei` renomeando o marcador (`nuclei_probed_<modo>`), mas o mesmo defeito existia em `nmap_sweep` e `ptr_lookup`: o marcador guardava só o bloco. Consequência medida: a segunda passada `ampliado` (1.314 portas) **pularia todos os 400 blocos** que a passada `core,moderno` (241) marcou, e o relatório diria "nenhuma porta nova" — quando a verdade seria "as outras 1.073 portas não foram varridas". Correção **genérica**: `Collector.reuse_markers()` só aceita marcador cuja **política registrada na rodada que o gravou** bate com a atual — mesmo critério do audit (compara só a chave que existe nos dois, para registro novo não invalidar dado antigo). Vantagens sobre renomear: retrocompatível (os 400 blocos seguem válidos), auditável por SQL e sem poluir nome de atributo. `policy_fields` mapeia observação→campo quando os nomes divergem (`ptr_lookup_verifica` x `ptr_lookup_verify`) e `current_policy` normaliza booleano para `true`/`false` (o `str(True)` do Python nunca casaria com o que a rodada grava). |
| D79 | **"A zona não é enumerável" é ACHADO de postura, não falha de medição** | o NSEC walk só existe em zona NSEC "de verdade". `dnssec_walk` (`dig +norecurse` ao autoritativo, tier 1) **classifica** — `sem_dnssec` (sem DNSKEY), `nsec3` (hash, não se anda), `black_lies` (cobertura mínima sintetizada, RFC 4470 — Route53/Cloudflare), `nsec` (aí sim anda e grava os nomes) — e só diz `indeterminado` quando não conseguiu decidir. Medido no parque: a zona usa **black_lies** (o `next` vem `\000.`), ou seja, enumeração por zona é BLOQUEADA por desenho — fato de postura que o relatório mostra. `+norecurse` é obrigatório: o recursivo responde SOA em vez de NSEC. |
| 2026-10-12 | 1 | **Tetos removidos + controle de soft-404 (D49-D51).** O usuário apontou que `endpoint_http_max=2000` era decisão minha disfarçada de default, e que crawl profundo não serve ao objetivo (quer tecnologia/vulnerabilidade, não mapa). Todos os tetos de investigação passaram a **0 = sem teto**, com a regra escrita em D49. Novo passo `baseline` (caminho de controle por host com hash de corpo) marcando `soft_404`/`catch_all`, e profundidade default 1 sem `-kf`. 4 testes novos (196 no total). |
| 2026-10-11 | 1 | **Passo 4b implementado: retomada por unidade.** `asm scan --resume N` continua a MESMA rodada com só os alvos pendentes (endpoint no nuclei, semente no crawl, bloco na varredura); escopo reconstruído do snapshot; `targets_pendentes()` no coletor base (padrão: re-executa tudo) e marcador positivo `endpoint_seed_measured`. 3 testes novos (191 no total). |
| 2026-10-11 | 1 | **Passo 4a implementado: persistência incremental.** Evidência/hash/contagem/linha em `tool_runs` desde o primeiro segundo; cada lote de `observe_batch_lines` vira fato assim que chega. Exigiu separar `parse` (por item) de `extra_observations` (agregados, com `resultado_status`) em 5 coletores, `batch_parse=False` para nmap/wildcard, e **corrigir um defeito grave que o teste expôs**: a observação rodava na thread de drenagem e a conexão SQLite é da thread principal — toda gravação incremental falhava em silêncio. 2 testes novos (188 no total). |
| 2026-10-11 | 1 | **Passo 3 implementado: perfis de velocidade + knobs explícitos.** `asm/speed.py` com `normal`/`gentil`/`agressivo`/`longa`, aplicado como base no `Config.load`; gravado na rodada e exibido no relatório; o audit passou a filtrar histórico por perfil. Katana ganhou `-retry`, `-s breadth-first` e `-hrl` (taxa POR HOST) explícitos — antes o retry era default implícito da ferramenta. 8 testes novos (186 no total). |
| 2026-10-11 | 1 | **Passo 2 implementado: coletor `published` (superfície declarada).** Busca 1×/host/rodada o catálogo versionado (`published@v1`) via `httpx -json -irr` (corpo no JSONL): core (robots/sitemap/security.txt), ampliado (openid-configuration/crossdomain), emergente (agents.txt/agents.json/llms.txt/ai.txt). Deriva caminhos de `Disallow`/`Allow` e de `<loc>` (índice e `.gz` por fetch stdlib limitado), com `declared_by` como PROCEDÊNCIA (o `endpoint_kind` segue medido) e tipo novo `metadado` para o arquivo em si. Guarda `declared_sha256`+tamanho (não o conteúdo), `published_absent` em 404 e `published_not_measured` quando não houve resposta; regra com curinga é CONTADA, não inventada; do `security.txt` guarda só o TIPO de contato (RFC 9116, campos repetíveis) e `security_txt_expirado` como achado. 13 testes novos (178 no total). |
| 2026-10-11 | 1 | **Especificado o passo 2 (superfície declarada) — código no próximo commit.** Pesquisa sobre `agents.txt`: existem **duas** propostas concorrentes (Internet-Draft individual `draft-car-agents-txt-wellknown-00`, out/2025, pedindo registro de `/.well-known/agents.txt`+`agents.json`; e um `/agents.txt` de raiz de uma spec de "LLM discoverability") — nenhuma é RFC, e `security.txt` é (RFC 9116). Adotado mesmo assim como grupo **emergente** rotulado: `agents.json` é desenhado para declarar a superfície de endpoints, que é exatamente o objetivo, e o custo é 1 requisição; o rótulo permite medir o acerto com dado. Mecanismo verificado: `httpx -json -irr` traz `body` no JSONL (não precisa de `-sr -srd` nem mapear arquivos). |
| 2026-10-11 | 1 | **Status por semente na enumeração (passo 1 de 4 acordados com o usuário).** O crawl passa a registrar o que **não** mediu: host com semente não alcançada recebe `flag=endpoint_seed_nao_medido`, e a rodada guarda medidas/não medidas/razão. O audit ganhou o sinal **causal** (`seed_health`) ao lado da queda de rendimento, o relatório diz "N semente(s) não medidas — não é o mesmo que 'sem caminhos'". Retrospectivo: 38,6% e 43,4% das sementes nunca alcançadas. Sandbox passou a deixar o crawl **desligado por padrão** (etapa pesada é opt-in no teste). 165 testes. |
| 2026-10-11 | 1 | **Audit passa a julgar queda em etapa de descoberta — e já pegou a rodada 2.** Régua nova: `grow` é julgado pelo rendimento absoluto contra o máximo histórico **de entrada comparável** (piso e teto). Rodada 2 virou `colapsada` com motivo: *"endpoints: 1198 de saída contra 3967 já medido (70% de queda)"*. Investigação da causa (arquivos de evidência + conjuntos): katana **exit 0** nas duas, mesmas sementes — é **não-determinismo do crawl** (588 endpoints em comum, 411 só na 1, 185 só na 2). Consequência registrada em D39: a camada de endpoint se lê pelo acumulado (`entities`), não pela rodada. 163 testes. |
| 2026-10-11 | 1 | **nuclei implementado e primeira leva medida (rodada 2, veredito ok).** 40 endpoints cobertos (raiz primeiro), 74 achados, 173 pendentes para a próxima. Confirmou versão (IIS 10.0, ASP.NET 4.0.30319, Nginx 1.27.5/1.29.5/1.30.4/1.31.x) e trouxe achados reais: **`nginx-eol` (Nginx 1.27.5 fora de suporte)**, **`tomcat-stacktraces` (2 endpoints com stack trace exposto)**, `waf-detect` (16), `tech-detect` (15), `bigip-detect`, `cloudfoundry-detect`, `oidc-detect`, `s3-detect`. **Observação honesta:** o katana devolveu 1198 linhas de crawl contra 3967 da rodada 1 (3,3× menos) — o enumerador tem variância de rendimento e o audit **não** a acusa (expectativa `grow` não é julgada). Próximo ajuste natural: checar *queda* de rendimento em etapa de descoberta. |
| 2026-10-11 | 1 | **`endpoint_kind`: aplicação ≠ caminho.** Derivação que separa aplicação/API/estático/erro/bloqueio (zero pacote novo; recomputável com `asm annotate --only endpoint_kind`). Rodada 1: 906 classificados → **estático 423, aplicação 403, erro 68, api 8, bloqueio 4**; 29 hosts com mais de uma aplicação (três hosts com 113, 57 e 45 endpoints — portais Open Journal Systems, `/Account/LogOn` em ASP.NET MVC). A própria rodada corrigiu a regra: `/v2/assets/index-*.css` era classificado como API por prefixo de versão — extensão passou a vencer prefixo, e `/v1..v3` soltos saíram da lista de prefixos. 153 testes. |
| 2026-10-11 | 1 | **Rodada 1 do modelo em camadas (banco zerado/arquivado).** 85 min, veredito `ok` nos 7 passos, progresso visível na tela (heartbeat). Resultado: 1.707 hosts + **999 endpoints**; produto/versão por caminho virou inventário (Open Journal Systems 3.4.0.9, PHP 5.6.40, Apache 2.4.6, IIS 10.0, ASP.NET 4.0.30319, OutSystems, Power BI, Genesys 9.0, Next/React/Vue, Express). `Server` por endpoint: snow_adc 85, cloudflare 41, AmazonS3 26, nginx 1.31.x, **BigIP 9**, sfdcedge 14. DNS agora classificado: NOERROR 871 / NXDOMAIN 824 / inconclusivo 0,4%. **Limite honesto descoberto:** o `Server` é normalizado pela borda, então "IIS em `/` e Tomcat em `/api`" aparece nos *produtos*, não no `Server` — e o crawl traz estáticos, então falta `endpoint_kind` para a visão de "aplicações por host" ser fiel. |
| 2026-10-11 | 1 | **Etapa C + reset arquivado.** Coletor `endpoint_http` (httpx **por URL**) caracteriza o caminho e grava na camada `endpoint:` — sem `-jarm`/`-cname` (outras camadas) e **reaproveitando o parser do httpx de host**, para as regras de privacidade existirem num lugar só. Dois defeitos reais apareceram e foram corrigidos: (1) `filter_targets` deduplicava pelo **host canônico**, então dois caminhos do mesmo host colapsavam em um (o passo recebia 1 de 2 endpoints) — a identidade do alvo passou a ser o texto endereçado; (2) `http_url` e `http_location` **não passavam pelo sanitizador**, e redirect com `?token=` ia para o banco em claro. Também nesta rodada: `asm reset` (arquiva banco+evidência, escreve manifesto, exige `--yes`). 145 testes. |
| 2026-10-11 | 1 | **Etapa B: enumeração de CAMINHO (endpoint).** Coletor `endpoints` (katana, tier 1) com o caminho nascendo do que a aplicação **publica**: `-kf all` (robots/sitemap) + crawl raso `-fs rdn`, taxas baixas. Modo registrado na rodada (`endpoint_discovery_mode`/`endpoint_seeds`/`endpoint_seeds_truncated`), cobertura por rodada (`endpoint_found`, `endpoint_hosts_reached`, `endpoint_out_of_scope`), `path_raw` quando a forma bruta difere da canônica, e **só o NOME do parâmetro de query** (valor pode ser token). `-aff` (preencher formulário) fica de fora por ser escrita = tier 3. `canon_host`/`canon_domain` passaram a aceitar URL completa (antes `https://x` virava `https` e o alvo era descartado como fora de escopo). 138 testes. |
| 2026-10-11 | 1 | **Etapa A: camada de caminho (endpoint).** `endpoint_key`/`canon_path`/`split_endpoint`; seção "Aplicações por endpoint" com a visão "host com mais de uma aplicação". 132 testes. |
| 2026-10-11 | 1 | **`asm audit`: a rodada passa a carregar o veredito da própria medição.** `audit_run` compara aproveitamento por etapa com o máximo histórico e o grau de DNS inconclusivo; cada coletor declara `yield_expectation` (high/low/grow/n/a), então o audit não tem regra por ferramenta. Veredito gravado (`measurement_verdict`), coluna em `asm runs`, cabeçalho no relatório, comando `asm audit [--run N | --all]`. **Resultado retroativo: só a rodada 4 é `ok`; 14 das 16 são colapsada/suspeita**, com DNS inconclusivo de 46–56% na maioria. Orçamento de DNS corrigido no config do operador (`-t 30 -rl 50 -timeout 5 -retry 3`, era `-t 150 -timeout 3 -retry 1`) e `port_scan_control` apontado para serviços medidos abertos hoje. 121 testes. |
| 2026-10-11 | 1 | **Faixa de escopo com procedência + fan-out por camada + cobertura de varredura.** Usuário apontou que os outros 3 CIDRs não eram dele (eu derivei de SPF, que lista TERCEIROS) e que o código tem de ser genérico/sustentável, não feito para a rede dele. Implementado: `CidrGrant {range, authorized_by}` com aborto no preflight; `tlsx` sobre todo host com A/AAAA (era dependente do sucesso do httpx — 15 alvos de 868); novo passo `naabu_discover` para ativo só-IP no espaço declarado (portas de descoberta 80,443, blocos /24 retomáveis, cobertura registrada); `extra_observations` no coletor base. 114 testes. |
| 2026-10-11 | 1 | **Correção conceitual do usuário: ASM externo não se mede de dentro.** eu havia sugerido coletar na rede corporativa; o usuário apontou que o objetivo é a visão do atacante pela Internet. Implementado `vantage_label` (config) gravado por rodada, coluna no `asm runs`, cabeçalho no relatório e **aviso no diff quando os vantages diferem**. Recomendação corrigida: **VPS/IP público fixo entre rodadas** (registrado no `AGENTS.md` como D25). 92 testes. |
| 2026-10-11 | 1 | **Coleta em outra rede + import (migração 0005).** `asm export` passou a levar proveniência completa (argv/exit/duração/sha, `tool_run_id`, `origin`, `derivation`) e `asm import` traz a rodada coletada na rede corporativa para o banco canônico: idempotente (chave = sha256 do pacote), copia a evidência bruta e reescreve os caminhos, recalcula vida das entidades e histórico. Motivo: o yield de HTTP aqui foi 39/868 (caminho/UA), e a coleta boa deve sair de onde o DNS/egress são confiáveis. `git archive` gera o pacote de código (144 KB) para levar. 90 testes. |
| 2026-10-11 | 1 | **Atribuição de serviço/SO (pedido do usuário).** Migração 0004 separa `collect` de `derive` (o modelo tratava os dois igual e derivação acumulava valor antigo). Novo `asm/fingerprints.py` (regras versionadas: `os`, `app_server`, `edge`, `service_kind`) + `asm/ports.py`, `asm annotate --only providers,fingerprints`, seção "Atribuição de serviço / SO" com confiança e evidência por linha. Bug pego pelo próprio teste: agulha de nome curto casando por substring (`git`↔"digital", `ci`↔"assist*n*cia") inflava CI/CD (§6.27). Rodada 16: 312/1693 hosts atribuídos — 101 nomes de homologação, 76 CMS, 26 API, 23 CI/CD, 18 VPN, 9 DNS, 25 com borda WAF/CDN. 81 testes. |
| 2026-10-11 | 1 | **Tier 2 (naabu + nmap) + `gowitness` instalado.** Coletores novos, gate de TCP, seção "Serviços expostos", `asm/ports.py`, teste estático de SQL. Debug com escopo mínimo (`scope-debug.json`) e com `hping3`/`scapy`: descoberto que o ambiente é **WSL2 espelhado** (SYN cru não retorna → `nmap -sT`), que `naabu -top-ports` só aceita 100/1000/full e que `-timeout` exige unidade (`800ms`). Usuário trocou o resolver da máquina no meio das rodadas 10–15 → marcadas como contaminadas (§6.26) e criado `flag=dns_lost`. Rodada 16 limpa: **tier 2 validou** (8 serviços; 53/tcp sensível atribuída corretamente após corrigir o cross-join que voltou, agora com teste estático). 68 testes. |
| 2026-10-10 | 1 | **Etapa 3 (httpx + tlsx).** Coletores novos, seções "Web exposto (HTTP/TLS)" e "Nomes descobertos em certificado (SAN)" + passada extra `dnsx_san`. Rodadas 8 e 9 no escopo do cliente (tier 1). Bugs encontrados/corrigidos: cross join no `resolved_hosts` (§6.16), vigência multivalorada (migração 0003 + `rebuild-history`, §6.20), vazamento de escopo entre rodadas (§6.21), timeout agressivo de TLS gerando falso negativo (§6.18), SAN de plataforma poluindo evidência (§6.19), testes saindo para a rede (§6.22), `tlsx` não aceita `-san` com outros probes (§6.17). 65 testes. |

### Próxima sessão começa por
1. Ler este arquivo (e `README.md` se precisar do ponto de vista do usuário).
2. Pedir ao usuário a **especificação das alterações do relatório** (§10.1).
3. Implementar em `asm/report.py`, com testes, regenerando relatório das rodadas 5–7
   **sem recoletar**.

| 2026-10-15 | 5b | **Medição de pico para dimensionar a VM (tier 1 completo, ~2 h 20, 4.184 endpoints).** Monitor próprio lendo `/proc` (o `time -v` só dá o pico do processo que espera). Resultado: **orquestrador Python 194 MB**, `httpx` **554 MB** (4.184 URLs em `endpoint_http` × 20 threads), `katana` 266 MB, `whatweb` 250 MB, `gau`/`dnsx`/`tlsx`/`subfinder` 51–89 MB — **pico da soma 746 MB**. Conclusão: **1 GB não serve**; 2 GB é o mínimo, 4 GB confortável. Quem consome memória são os **binários**, não o orquestrador — e o orquestrador só ficou em 194 MB por causa do D83 (antes, um crawl de 244 MB de texto o levaria a ~2 GB). Números gravados em §6.32. |
| 2026-10-15 | 5 | **Dimensionamento para VM: o runner materializava a saída bruta (D83, §6.32).** Ao avaliar uma VM de 2 vCPU/1 GB, descobri que o runner escrevia a saída em fluxo e depois a **trazia de volta com `read_text()`** — só para descartá-la (os lotes já haviam sido observados). Medido no crawl real da rodada 1 (**869 MB**): `read_text()` sozinho → **7.839 MB** de pico, porque o `str` do Python usa 4 bytes/caractere fora do plano básico. Correção: `json_lines()` percorre o **arquivo linha a linha**, o parcial lê só a **cauda** (`tail_lines`) e `stdout_text()` é a leitura explícita de quem precisa do texto todo (XML do nmap, whatweb). Pico no mesmo arquivo: **318 MB**; com o crawl default atual (~244 MB) fica ~100 MB. Bug colateral que os testes pegaram (15 falhas): o parcial devolvia `stdout=""` para dizer "nada a parsear", mas com streaming **vazio passou a significar "leia o arquivo"** → contagem dobrada; agora zera também `stdout_path`. Mais: `scripts/install-tools.sh` (idempotente, com `--check`/`--offline` para ambiente isolado) e a tabela de viabilidade no Windows (WSL2 recomendado). **308 testes verdes.** |
| 2026-10-15 | 4 | **Preparação para o run full: agregação por etapa (D81) + gate revalidado durante a etapa longa (D82).** (a) A varredura por bloco geraria **1.648 linhas** na tabela de proveniência e o audit julgaria 1.648 "etapas" em vez de uma: `Store.tool_runs_aggregated()` passa a dar uma linha por etapa (entradas/saídas/duração somadas, status do **pior caso**) e as consultas de histórico do audit somam por rodada. Medido na rodada 16: a tabela caiu de **410 linhas de `nmap_sweep` para 1**. Junto: `nmap` voltou a `step=nmap` — o nome por porta quebrava o mapa etapa→coletor do audit, que então **nunca julgava** o passo. (b) O gate de TCP rodava só no preflight; num sweep de ~18 h, uma queda do caminho no meio (medida hoje: ~2 h com o egress geral ok) viraria `filtered` por horas — agora `nmap_sweep_gate_every_blocks` (25) revalida e **para com o parcial preservado**, registrando `nmap_sweep_gate_failed`. **308 testes verdes.** |
| 2026-10-15 | 3 | **D80: a janela de reuso passa a comparar a POLÍTICA (não o nome do marcador) + 2 bugs de rodada real.** (a) O D77 foi corrigido só no `nuclei`; o mesmo defeito estava em `nmap_sweep` e `ptr_lookup`, e ele **bloquearia** a segunda passada `ampliado`: os 400 blocos marcados sob `core,moderno` (241) seriam pulados e o relatório diria "nenhuma porta nova". Correção genérica em `Collector.reuse_markers()` — compara a política REGISTRADA da rodada que gravou o marcador; **retrocompatível** (medido: com catálogo igual reconhece os 400 blocos; com `ampliado` reconhece 0) e auditável por SQL. Bug latente no caminho: `ptr_lookup_verifica` (observação) x `ptr_lookup_verify` (config) — 2 dos 4 knobs nunca entravam na comparação; resolvido com `policy_fields` + normalização de booleano (`true`/`false`). (b) Rodada real (resume 16) revelou que `NmapCollector._pendentes` só era inicializado no caminho positivo: a etapa saía `error` no caso comum (§6.31, teste que falha antes do fix). (c) **Achado operacional:** o gate de TCP **reprovou** — os 3 controles morreram, 10 serviços antes abertos dão timeout, e o egress geral está ok (1.1.1.1/Google em 0,03 s). A varredura fica bloqueada até haver controle vivo; o gate evitou reportar "nenhuma porta aberta" como fato (§6.24/D19). **307 testes verdes.** |
| 2026-10-15 | 3 | **Três itens da lista de descoberta, em ordem e na camada certa.** (9) **Tiers documentados** no produto: seção nova no `README.md` (tabela 0–3, por que tier 3 é modelado mas não habilitado, guardrails) + ajuste em §1.2/§7; `CMDB` marcado como **fora de escopo** (ASM externo puro). (10) **`dnssec_walk`** (D79): `dig +norecurse` no autoritativo, tier 1 — classifica `sem_dnssec`/`nsec3`/`black_lies`/`nsec` e anda a corrente quando é NSEC de verdade. Medido na zona do parque: **`black_lies`** → não enumerável. Dois bugs pegos na validação real: o `dnsx` grava `ns` em `host:` (não `domain:`) e a prova NSEC precisa do **dono** do registro (senão um nome escapa da corrente). (11) **`wayback`** (D78): `gau`, tier 0, roda **antes do `dnsx`** (nome novo resolvido na mesma rodada — 33 hosts resolvidos na r. 29) e marca caminho `historico=sim`. Dedup antes do teto (o arquivo repete URL por anos; 152.753 "truncadas" eram quase todas duplicata). **Bug de fundo achado no caminho (item 13 da §10.3):** o `audit` exigia `input_count >= 20` para a régua e, como `wayback` mede 1 domínio, uma fonte que devolveu **0** URL (API fora do ar, r. 30) passou como `ok` contra 500 da r. 29; o piso agora é relativo à entrada — a r. 30 vira `colapsada`. Também corrigido um descritor de arquivo vazando no `Runner` quando o executável não existe. **299 testes verdes** (+14). |
| 2026-10-15 | 2 | **nuclei `findings` validado em recorte + bug de janela de reuso (D77).** O /24 com mais HTTP confirmado (56 hosts) virou escopo-recorte (`domains` = hosts com HTTP na rodada 21): rodada 23 mediu 23 endpoints aplicacao/api → **0 achados** em critical/high/medium. Controle positivo em `info` achou `cookies-without-secure` e `cookies-without-httponly` (JSESSIONID/TS01b975e3) — o mecanismo casa, o resultado limpo é real. Custo: 1.187 templates, ~30-55 s/alvo, ~33 rps; o `percent` das stats não chega a 100% (o `total` é superestimado) — a prova de conclusão é `nuclei -silent` + “Scan completed” no log INFO. **Bug encontrado e corrigido (D77):** a janela de reuso usava `nuclei_probed` genérico, então `findings` pulava em silêncio os 10 endpoints que `produto` medira (rodada 21) na mesma janela de 7 dias; agora o marcador carrega a política (`nuclei_probed_produto` / `nuclei_probed_findings_<hash de tags|severity>`), com teste que falha antes do fix. **Severidade ampliada** para `critical,high,medium,low,info` (decisão do operador): sem `info` o resultado era “0 achados” que parecia ambiente limpo. **Rodada 24** (passada completa, política nova): 36/36 alvos, 0 pulados, **26 achados em 7 endpoints** — `missing-cookie-samesite-strict` (6), `http-missing-security-headers` (2), `missing-sri` (1), **`swagger-api`** (1 endpoint de API); todos `info`. O audit marcou a etapa como `não julgada` pela mudança de política (D59 funcionando). 285 testes verdes. |
| 2026-10-15 | 2 | **Validação do nuclei modo `produto` (rodada 21) + arquitetura de tiers documentada.** Correções no nuclei: (a) CWD do subprocesso = `~/nuclei-templates` (o nuclei resolve templates relativos ao diretório de trabalho, não ao arquivo do workflow); (b) techs herdam de `host:` para `endpoint:` (httpx/whatweb medem por host, nuclei roda por endpoint). Resultado: 29 alvos, 130 observações, 3 findings (Microsoft Azure Default Page, Apache Detection ×2), 54 produtos detectados, 50 sem workflow, 4 workflows casados (apache, azure, bigip, centos). Tier 3: removido a frase "não existe" — o software **modela** tiers 0–3 (cada coletor declara `tier`, `policy.py` recusa se `tier_max` < tier, `--allow-unauthorized` só laboratório), mas não habilita coletores tier 3 por padrão (D8). CMDB removido das pendências: ASM externo puro, sem acesso à rede interna. Pendências novas: Wayback Machine (`gau`/`waybackurls`), DNSSEC NSEC walking. 284 testes verdes. |
