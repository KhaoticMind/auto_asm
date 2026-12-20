"""Carry-over entre rodadas: memória de candidatos, medição sempre fresca.

Rodada independente depende da fonte passiva, que **pisca** entre rodadas
(§6.2/13: `gau` deu 153 k linhas numa rodada e 0 na seguinte). Um host que
deixou de ser descoberto não deixou de existir — e o diff que só olha a rodada
corrente transformaria esse piscar em "desaparecido" falso.

Este módulo semeia candidatos de rodadas anteriores para serem **re-medidos**
na rodada nova. A memória nunca copia fato vivo (isso fabricaria falso
positivo — proibido): ela só diz "teste isto de novo". A procedência é
explícita (`source=carryover:run-N`), distinguindo o que veio da memória do
que veio de fonte fresca, e o `audit` continua pegando fonte passiva quieta.

**Aposentadoria** (janela em DIAS, não em rodadas — o analista roda quantas
rodadas quiser num dia sem aposentar ativo): host sai da semente quando
`carryover_max_dead_days` dias se passaram desde a última vez que respondeu
vivo E existe medição negativa posterior. Sem apagar nada do banco (histórico
preservado — inv. 4). Se o ASM ficar parado além da janela, nada aposenta no
escuro: sem medição negativa não há aposentadoria, e a próxima rodada re-mede.

Camadas (`carryover_layers` em config):
- `hosts`/`endpoints` (Entrega 1, tier 1);
- `ips` (Entrega 2): IPs que já tiveram reverso (`ptr`) em rodada medida anterior,
  re-consultados no `ptr_lookup` em modo `observed` — só CIDR explícito
  (`ip_in_scope`, que já aplica `exclude_cidrs`);
- `services` (Entrega 2): `(ip, porta)` abertos em rodada medida anterior,
  re-sondados pelo `nmap -sV` mesmo quando o bloco está na janela de reuso do
  sweep. Tier 2: só com o gate de TCP aprovado e IP em CIDR autorizado.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timezone

from asm.keys import host_key

# chunks de bundle com hash de conteúdo: mudam a cada deploy de front,
# carregar isso seria bola de neve (mesmo regex do digest).
_CHUNK_RE = re.compile(r"(?:chunk-|[A-Za-z0-9]+-)[A-Z0-9]{8}\.(?:js|css)$")

# kinds de endpoint que valem re-medição (superfície viva). `historico=sim`
# (wayback), `catch_all` e `estatico` NÃO são carregados: arquivo histórico e
# chunk de JS não são superfície que mudou.
_KINDS_VIVOS = {"aplicacao", "api", "metadado", "bloqueio"}

# status HTTP que prova caminho vivo / caminho morto (para aposentadoria)
_HTTP_VIVO = {"200", "201", "204", "301", "302", "307", "308",
              "401", "403", "405", "429", "500", "502", "503"}
_HTTP_MORTO = {"404", "410"}

_STATUS_MEDIDO = ("done", "done_with_errors")


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _rodadas(conn, run_id: int) -> list[tuple[int, datetime]]:
    """Rodadas ANTERIORES já medidas, em ordem, com timestamp de início."""
    rows = conn.execute(
        "SELECT id, started_at, finished_at FROM runs "
        "WHERE id < ? AND status IN (?, ?) ORDER BY id",
        (run_id, *_STATUS_MEDIDO),
    ).fetchall()
    out = []
    for r in rows:
        ts = _parse(r["started_at"]) or _parse(r["finished_at"])
        if ts:
            out.append((int(r["id"]), ts))
    return out


def _seed_record(store, run_id: int, scope, key: str, etype: str,
                 origem_run: int, label: str | None) -> None:
    store.observe(run_id, key, etype, "source", f"carryover:run-{origem_run}",
                  label=label or key.split(":", 1)[1])


def _record_stats(store, run_id: int, scope, nome: str, valor: int) -> None:
    anchor_key, anchor_type, anchor_label = scope.measurement_anchor()
    store.observe(run_id, anchor_key, anchor_type, f"carryover_{nome}", str(valor),
                  label=anchor_label)


def _layers(cfg) -> set[str]:
    return {t.strip() for t in str(cfg.carryover_layers).split(",") if t.strip()}


def seed_hosts(store, run_id: int, scope, cfg, log: logging.Logger,
               dry_run: bool = False) -> dict:
    """Semeia hosts já-resolvidos de rodadas anteriores para re-medição no `dnsx`.

    Critério de entrada: resolveu (`NOERROR`) em alguma rodada medida anterior
    e continua no escopo ATUAL (`filter_hosts`/exclusões — nunca vaza entre
    escopos, §6.21). Host já descoberto nesta rodada não é semeado (a fonte
    fresca trouxe de volta; carregar seria proveniência falsa).
    """
    saida = {"seeded": 0, "retired": 0}
    layers = {t.strip() for t in str(cfg.carryover_layers).split(",") if t.strip()}
    if not cfg.carryover_enabled or "hosts" not in layers:
        return saida
    conn = store.conn
    rounds = _rodadas(conn, run_id)
    if not rounds:
        return saida

    descobertos = {r[0] for r in conn.execute(
        "SELECT DISTINCT entity_key FROM run_observations "
        "WHERE run_id = ? AND entity_key LIKE 'host:%'", (run_id,))}

    # último run em que cada host respondeu NOERROR (rodadas em ordem)
    vivo_em: dict[str, tuple[int, datetime]] = {}
    for rid, ts in rounds:
        for r in conn.execute(
            "SELECT DISTINCT entity_key FROM run_observations "
            "WHERE run_id = ? AND entity_key LIKE 'host:%' "
            "AND attribute = 'dns_status' AND value = 'NOERROR'", (rid,)
        ):
            vivo_em[r[0]] = (rid, ts)

    agora = datetime.now(timezone.utc)
    teto = int(cfg.carryover_max_dead_days)
    for key in sorted(vivo_em):
        label = key.split(":", 1)[1]
        if key in descobertos or scope.is_excluded_pattern(label) \
                or not scope.domain_in_scope(label):
            continue
        origem, ts_vivo = vivo_em[key]
        morto_depois = conn.execute(
            "SELECT 1 FROM run_observations o WHERE o.entity_key = ? "
            "AND o.attribute = 'dns_status' AND o.value != 'NOERROR' "
            "AND o.run_id > ? LIMIT 1", (key, origem)
        ).fetchone() is not None
        idade_dias = (agora - ts_vivo).days
        if morto_depois and idade_dias > teto:
            saida["retired"] += 1
            continue
        saida["seeded"] += 1
        if not dry_run:
            _seed_record(store, run_id, scope, key, "host", origem, label)
    if not dry_run:
        _record_stats(store, run_id, scope, "hosts_seeded", saida["seeded"])
        _record_stats(store, run_id, scope, "hosts_retired", saida["retired"])
        store.conn.commit()
    log.info(
        "carry-over hosts: %d re-medido(s) da memória%s, %d aposentado(s) "
        "(janela %d dias)", saida["seeded"],
        " [simulação]" if dry_run else "", saida["retired"], teto,
    )
    return saida


def seed_endpoints(store, run_id: int, scope, cfg, log: logging.Logger,
                   dry_run: bool = False) -> dict:
    """Semeia caminhos vivos de rodadas anteriores para re-medição no
    `endpoint_http` — só quando o host está VIVO nesta rodada (DNS medido
    `NOERROR`), pois caminho de host morto não é superfície a re-medir.

    Filtro de candidatos: `endpoint_kind` em superfície viva, sem
    `historico=sim`, sem chunk de bundle. Aposentadoria: a última medição HTTP
    do caminho é morta (404/410) e tem mais de `carryover_max_dead_days`.
    """
    saida = {"seeded": 0, "retired": 0}
    layers = {t.strip() for t in str(cfg.carryover_layers).split(",") if t.strip()}
    if not cfg.carryover_enabled or "endpoints" not in layers:
        return saida
    conn = store.conn
    rounds = _rodadas(conn, run_id)
    if not rounds:
        return saida

    vivos_agora = {r[0] for r in conn.execute(
        "SELECT DISTINCT entity_key FROM run_observations "
        "WHERE run_id = ? AND entity_key LIKE 'host:%' "
        "AND attribute = 'dns_status' AND value = 'NOERROR'", (run_id,))}
    if not vivos_agora:
        log.info("carry-over endpoints: sem host vivo medido nesta rodada — nada semeado")
        return saida

    descobertos = {r[0] for r in conn.execute(
        "SELECT DISTINCT entity_key FROM run_observations "
        "WHERE run_id = ? AND entity_key LIKE 'endpoint:%'", (run_id,))}

    agora = datetime.now(timezone.utc)
    teto = int(cfg.carryover_max_dead_days)
    candidatos: dict[str, tuple[int, datetime]] = {}
    for rid, ts in rounds:
        # UMA varredura por rodada (88k endpoints × N rodadas não pode virar
        # N+1 de consulta): agrupa atributos em memória
        dados: dict[str, dict[str, set]] = {}
        for k, a, v in conn.execute(
            "SELECT entity_key, attribute, value FROM run_observations "
            "WHERE run_id = ? AND entity_key LIKE 'endpoint:%'", (rid,)
        ):
            dados.setdefault(k, {}).setdefault(a, set()).add(v)
        for key, attrs in dados.items():
            if "sim" in attrs.get("historico", set()):
                continue
            kinds = attrs.get("endpoint_kind", set())
            if not (kinds & _KINDS_VIVOS) or kinds & {"catch_all", "estatico"} \
                    or _CHUNK_RE.search(key):
                continue
            host = host_key(key.split(":", 1)[1].split("/")[0])
            if host not in vivos_agora:
                continue
            candidatos[key] = (rid, ts)  # última aparição viva
    # aposentadoria: última medição HTTP do caminho é morta e velha
    ultimo_http: dict[str, tuple[int, str, datetime]] = {}
    for k, rid, v, ts_s in conn.execute(
        "SELECT o.entity_key, o.run_id, o.value, r.started_at "
        "FROM run_observations o JOIN runs r ON r.id = o.run_id "
        "WHERE o.attribute = 'http_status' AND o.entity_key LIKE 'endpoint:%'"
    ):
        ts = _parse(ts_s)
        if not ts:
            continue
        cur = ultimo_http.get(k)
        if cur is None or rid > cur[0]:
            ultimo_http[k] = (rid, v, ts)
    for key in sorted(candidatos):
        if key in descobertos:
            continue
        ultimo = ultimo_http.get(key)
        if ultimo and ultimo[1] in _HTTP_MORTO \
                and (agora - ultimo[2]).days > teto:
            saida["retired"] += 1
            continue
        origem, _ts = candidatos[key]
        saida["seeded"] += 1
        if not dry_run:
            _seed_record(store, run_id, scope, key, "endpoint", origem,
                         key.split(":", 1)[1])
    if not dry_run:
        _record_stats(store, run_id, scope, "endpoints_seeded", saida["seeded"])
        _record_stats(store, run_id, scope, "endpoints_retired", saida["retired"])
        store.conn.commit()
    log.info(
        "carry-over endpoints: %d re-medido(s) da memória%s, %d aposentado(s)",
        saida["seeded"], " [simulação]" if dry_run else "", saida["retired"],
    )
    return saida


def seed_ips(store, run_id: int, scope, cfg, log: logging.Logger,
             dry_run: bool = False) -> dict:
    """Semeia IPs já consultados no reverso para re-consulta no `ptr_lookup`.

    Só vale em modo `observed` (em `declared` o espaço inteiro já é varrido por
    bloco, e em `off` o passo não roda). Critério de entrada: teve `ptr` em
    alguma rodada medida anterior e continua em CIDR explícito
    (`ip_in_scope` — aplica `exclude_cidrs`). Aposentadoria: mais de
    `carryover_max_dead_days` desde o último reverso positivo E uma rodada
    posterior em que o `ptr_lookup` foi exercido (houve `ptr` de algum IP) sem
    reverso deste IP. A marca `source=carryover:run-N` é consumida por
    `PtrLookupCollector._alvos_observados` (união com os IPs conhecidos).
    """
    saida = {"seeded": 0, "retired": 0}
    if not cfg.carryover_enabled or "ips" not in _layers(cfg):
        return saida
    if not getattr(cfg, "ptr_lookup_enabled", True) \
            or str(getattr(cfg, "ptr_lookup_mode", "") or "").strip().lower() != "observed":
        return saida
    conn = store.conn
    rounds = _rodadas(conn, run_id)
    if not rounds:
        return saida

    # IPs já conhecidos nesta rodada (A/AAAA medidos) entram pela janela normal
    conhecidos_agora = {
        str(r[0]) for r in conn.execute(
            "SELECT DISTINCT value FROM run_observations "
            "WHERE run_id = ? AND attribute IN ('a', 'aaaa', 'ip')", (run_id,))}

    ultimo_positivo: dict[str, tuple[int, datetime]] = {}
    for rid, ts in rounds:
        for (key,) in conn.execute(
            "SELECT DISTINCT entity_key FROM run_observations "
            "WHERE run_id = ? AND entity_key LIKE 'ip:%' AND attribute = 'ptr'", (rid,)):
            ultimo_positivo[key.split(":", 1)[1]] = (rid, ts)

    agora = datetime.now(timezone.utc)
    teto = int(cfg.carryover_max_dead_days)
    for ip in sorted(ultimo_positivo):
        if ip in conhecidos_agora or not scope.ip_in_scope(ip):
            continue
        origem, ts_vivo = ultimo_positivo[ip]
        negativo_depois = conn.execute(
            "SELECT 1 FROM runs r WHERE r.id > ? AND r.status IN (?, ?) "
            "AND EXISTS (SELECT 1 FROM run_observations x WHERE x.run_id = r.id "
            "            AND x.attribute = 'ptr') "
            "AND NOT EXISTS (SELECT 1 FROM run_observations y WHERE y.run_id = r.id "
            "            AND y.entity_key = ? AND y.attribute = 'ptr') LIMIT 1",
            (origem, *_STATUS_MEDIDO, f"ip:{ip}"),
        ).fetchone() is not None
        if negativo_depois and (agora - ts_vivo).days > teto:
            saida["retired"] += 1
            continue
        saida["seeded"] += 1
        if not dry_run:
            _seed_record(store, run_id, scope, f"ip:{ip}", "ip", origem, ip)
    if not dry_run:
        _record_stats(store, run_id, scope, "ips_seeded", saida["seeded"])
        _record_stats(store, run_id, scope, "ips_retired", saida["retired"])
        store.conn.commit()
    log.info(
        "carry-over ips: %d re-medido(s) da memória%s, %d aposentado(s) (janela %d dias)",
        saida["seeded"], " [simulação]" if dry_run else "", saida["retired"], teto,
    )
    return saida


def seed_services(store, run_id: int, scope, cfg, log: logging.Logger,
                  dry_run: bool = False) -> dict:
    """Semeia `(ip, porta)` abertos em rodadas anteriores para o `nmap -sV`.

    O sweep por bloco não re-sonda o bloco dentro da janela de reuso, então um
    serviço achado há dias ficaria sem identificação fresca. Aqui ele volta
    para a fila do `nmap` (que só olha porta comprovadamente aberta) — com os
    guardrails de tier 2: IP em CIDR explícito (`ip_in_scope`), e o chamador
    (pipeline) só invoca isto quando o gate de TCP não reprou. A marca
    `source=carryover:run-N` é consumida por `NmapCollector.services()`.
    Aposentadoria: mais de `carryover_max_dead_days` desde a última abertura
    E uma re-sonda posterior (`nmap_identify_attempt`) sem `state=open`.
    """
    saida = {"seeded": 0, "retired": 0}
    if not cfg.carryover_enabled or "services" not in _layers(cfg):
        return saida
    conn = store.conn
    rounds = _rodadas(conn, run_id)
    if not rounds:
        return saida

    abertos_agora = {
        r[0] for r in conn.execute(
            "SELECT DISTINCT entity_key FROM run_observations "
            "WHERE run_id = ? AND entity_key LIKE 'service:%' "
            "AND attribute = 'state' AND value = 'open'", (run_id,))}

    ultimo_aberto: dict[str, tuple[int, datetime]] = {}
    for rid, ts in rounds:
        for (key,) in conn.execute(
            "SELECT DISTINCT entity_key FROM run_observations "
            "WHERE run_id = ? AND entity_key LIKE 'service:%' "
            "AND attribute = 'state' AND value = 'open'", (rid,)):
            ultimo_aberto[key] = (rid, ts)

    agora = datetime.now(timezone.utc)
    teto = int(cfg.carryover_max_dead_days)
    for key in sorted(ultimo_aberto):
        if key in abertos_agora:
            continue
        _tipo, label = key.split(":", 1)
        ip, _sep, resto = label.partition(":")
        if not _sep or not scope.ip_in_scope(ip):
            continue
        origem, ts_vivo = ultimo_aberto[key]
        negativo_depois = conn.execute(
            "SELECT 1 FROM runs r WHERE r.id > ? AND r.status IN (?, ?) "
            "AND EXISTS (SELECT 1 FROM run_observations x WHERE x.run_id = r.id "
            "            AND x.entity_key = ? AND x.attribute = 'nmap_identify_attempt') "
            "AND NOT EXISTS (SELECT 1 FROM run_observations y WHERE y.run_id = r.id "
            "            AND y.entity_key = ? AND y.attribute = 'state' AND y.value = 'open') "
            "LIMIT 1",
            (origem, *_STATUS_MEDIDO, key, key),
        ).fetchone() is not None
        if negativo_depois and (agora - ts_vivo).days > teto:
            saida["retired"] += 1
            continue
        saida["seeded"] += 1
        if not dry_run:
            _seed_record(store, run_id, scope, key, "service", origem, label)
    if not dry_run:
        _record_stats(store, run_id, scope, "services_seeded", saida["seeded"])
        _record_stats(store, run_id, scope, "services_retired", saida["retired"])
        store.conn.commit()
    log.info(
        "carry-over services: %d re-sondado(s) da memória%s, %d aposentado(s) "
        "(janela %d dias)", saida["seeded"], " [simulação]" if dry_run else "",
        saida["retired"], teto,
    )
    return saida