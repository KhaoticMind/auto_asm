# Retomada de sessão — cole isto no começo de uma sessão nova

> Este arquivo existe para **sobreviver à compactação de contexto**. Ele não substitui o
> `AGENTS.md` (que é a fonte de verdade) — ele aponta para lá e traz o mínimo para o agente
> novo não começar perdido. Mantenha os dois em sincronia ao fim de cada sessão.

---

## Prompt para colar (copie o bloco inteiro)

```text
Projeto: ~/auto_asm — ferramenta de ASM (Attack Surface Management) autocontida
em Python + SQLite, zero dependências, para o ambiente externo do cliente. Execute
tiers 0..3 (passivo → DNS → HTTP/TLS → porta/serviço), persiste tudo num banco canônico
auditável e produz relatório + diff entre rodadas.

ANTES de qualquer coisa:
1. Leia ~/auto_asm/AGENTS.md INTEIRO (fonte de verdade: objetivo, estado,
   invariantes, lições caras, pendências, log de decisões).
2. Leia o bloco "0-bis. COMECE AQUI" dele e a seção §10 (pendências).
3. Rode `cd ~/auto_asm && python3 -m unittest discover -s tests -t .` (81 testes,
   todos offline) e `python3 -m asm runs` para ver o estado das rodadas.

Regras que não se negociam (detalhe no §4.4 e §6 do AGENTS.md):
- `run_observations` é a verdade por rodada; `attribute_history` é cálculo sobre ela.
- `origin='collect'` é imutável; `derive` é substituível (`replace_derived` + `rebuild-history`).
- JOIN sempre com aliases distintos (`e.entity_key = o.entity_key`) — há teste estático.
- Alvo de coleta vem de `run_observations`, nunca de `entities.last_seen_run`.
- Tier 2 exige gate de TCP provado (`port_scan_control`) e CIDR declarado no escopo.
- Nenhuma ferramenta real pode ser alcançada nos testes (o sandbox aponta para fake ou
  /nonexistent/*).
- Nunca commitar `data/`, `reports/`, `scope*.json`, `config.json` (contêm achados e IPs
  internos do cliente).

Contexto de ambiente que já nos morderam: WSL2 com rede espelhada (SYN cru NÃO retorna →
usar CONNECT: `naabu -s c`, `nmap -sT`); `/etc/resolv.conf` é symlink para
/mnt/wsl/resolv.conf e 8.8.8.8/1.1.1.1 são bloqueados (usar o resolver do provedor, que é o
default via `Config.effective_resolvers()`); rede do analista instável contamina rodada —
se mexer na rede, marque a rodada como contaminada em `runs.notes`.

Próximo passo combinado: implementar `nuclei` (tier 2) com filtro apertado — ver §10.3b.
Antes de codar, me diga o que entendeu do estado e o plano.
```

---

## Cinco fatos que o agente novo precisa saber

1. **O banco é o produto.** `data/asm.sqlite3` tem 16 rodadas, ~285 mil observações, 4
   migrações, e é a fonte de todo relatório. Ele **não** está no git (133 MB) — mas está
   no disco e sobrevive à sessão.
2. **Relatório e derivação não precisam recoletar.** `asm report --run N` e
   `asm annotate --run N` recalculam de `run_observations`. Iterar é grátis.
3. **O que já foi entregue ao usuário:** enumeração passiva + DNS, wildcard gate, HTTP/TLS
   com descoberta por SAN de certificado, varredura de porta + serviço, classificação de
   provedor/ASN e atribuição de serviço/SO (todas com confiança e evidência), diff entre
   rodadas, export autocontido.
4. **Os achados reais do cliente** (IP interno em DNS público, CNAME dangling, nomes
   internos revelados, 101 nomes de homologação, `53/tcp` em um host do escopo, certificados
   expirando) estão em `reports/run-00*.md` e no banco — **não** em arquivo versionado.
5. **Pendências que dependem do usuário:** referência oficial da ROE (hoje é placeholder),
   validação manual do `53/tcp`, e decidir sobre os 54% do footprint que estão em AWS (não
   se varre por IP — é inventário de nuvem/CMDB).

---

## Como manter isto útil

Ao fim de cada sessão: atualize no `AGENTS.md` as seções **2 (estado)**, **8 (rodadas)**,
**10 (pendências)** e **12 (log)**; rode os testes; faça commit. Este arquivo só precisa
mudar quando o **ponto de partida** mudar (próximo passo ou regra nova).
