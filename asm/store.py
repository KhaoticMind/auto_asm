"""Camada de persistência: entidades, observações por rodada e histórico SCD2.

Modelo mental:

* `run_observations` é a **verdade por rodada**. É append-only e diz exatamente o
  que existia em cada rodada (logo, também o que NÃO existia).
* `attribute_history` é o **histórico de vigência** (SCD2 lite). Cada linha é um
  span de presença *consecutiva* do mesmo valor para (entidade, atributo).
  `valid_from_run` = rodada em que passou a valer, `valid_to_run` = rodada em que
  deixou de valer (NULL = vigente).

Consequência prática: "o que mudou na rodada N" = linhas com `valid_from_run = N`
(nasceu/algo novo) ou `valid_to_run = N` (encerrado). Sem tabela de diff, sem
comparar bancos.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Sequence

from .db import utcnow
from .keys import split_endpoint, split_key
from .scope import Scope

Observation = tuple[str, str, str, str, str]
"""`(entity_key, entity_type, label, attribute, value)` — o que os coletores emitem."""


class Store:
    def __init__(
        self,
        conn: sqlite3.Connection,
        logger: logging.Logger | None = None,
        *,
        max_value_len: int = 4096,
    ) -> None:
        self.conn = conn
        self.log = logger or logging.getLogger("asm")
        self.max_value_len = max_value_len
        row = conn.execute("PRAGMA database_list").fetchone()
        self.db_path: str = row["file"] if row else ""
        # preenche `root_domain` de entidades novas (injetado pelo pipeline)
        self.root_domain_fn: Callable[[str], str] | None = None

    # ================================================================= escopo/rodadas

    def ensure_scope(self, scope: Scope) -> int:
        row = self.conn.execute(
            "SELECT id FROM scopes WHERE name = ?", (scope.name,)
        ).fetchone()
        if row:
            self.conn.execute(
                "UPDATE scopes SET authorization_ref = ?, tier_max = ?, "
                "definition_json = ?, definition_hash = ? WHERE id = ?",
                (
                    scope.authorization_ref,
                    int(scope.tier_max),
                    scope.definition_json(),
                    scope.hash(),
                    row["id"],
                ),
            )
            return int(row["id"])
        cur = self.conn.execute(
            "INSERT INTO scopes(name, authorization_ref, tier_max, definition_json, "
            "definition_hash, created_at) VALUES (?,?,?,?,?,?)",
            (
                scope.name,
                scope.authorization_ref,
                int(scope.tier_max),
                scope.definition_json(),
                scope.hash(),
                utcnow(),
            ),
        )
        return int(cur.lastrowid)

    def start_run(
        self,
        scope: Scope,
        tier_max: int,
        *,
        notes: str | None = None,
        config_hash: str | None = None,
        status: str = "running",
    ) -> int:
        scope_id = self.ensure_scope(scope)
        cur = self.conn.execute(
            "INSERT INTO runs(scope_id, status, tier_max, started_at, config_hash, notes, "
            "authorization_ref, scope_snapshot_json, scope_hash) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                scope_id,
                status,
                int(tier_max),
                utcnow(),
                config_hash,
                notes,
                scope.authorization_ref,
                scope.definition_json(),
                scope.hash(),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def finish_run(
        self,
        run_id: int,
        status: str = "done",
        tool_versions: dict[str, Any] | None = None,
    ) -> None:
        self.conn.execute(
            "UPDATE runs SET status = ?, finished_at = ?, tool_versions_json = ? WHERE id = ?",
            (
                status,
                utcnow(),
                json.dumps(tool_versions or {}, sort_keys=True),
                run_id,
            ),
        )
        # Etapa que ficou `running` quando a rodada termina não pode ficar mentindo: ou o
        # processo foi morto (watchdog, kill, queda), ou a etapa nunca fechou a própria linha.
        # Fato: `interrupted`, com motivo — nunca "running" para sempre.
        self.conn.execute(
            "UPDATE tool_runs SET status = 'interrupted', "
            "error = COALESCE(error, 'etapa não concluída (processo interrompido)') "
            "WHERE run_id = ? AND status = 'running'",
            (run_id,),
        )
        self.conn.commit()

    def get_run(self, run_id: int) -> sqlite3.Row:
        row = self.conn.execute(
            "SELECT r.id, r.scope_id, r.status, r.tier_max, r.started_at, r.finished_at, "
            "       r.config_hash, r.tool_versions_json, r.notes, "
            "       COALESCE(r.authorization_ref, s.authorization_ref) AS authorization_ref, "
            "       COALESCE(r.scope_snapshot_json, s.definition_json) AS definition_json, "
            "       COALESCE(r.scope_hash, s.definition_hash) AS scope_hash, "
            "       s.name AS scope_name "
            "FROM runs r JOIN scopes s ON s.id = r.scope_id WHERE r.id = ?",
            (run_id,),
        ).fetchone()
        if row is None:
            raise KeyError(f"rodada {run_id} não encontrada")
        return row

    def latest_run_id(self, scope_name: str | None = None, *, include_planned: bool = False) -> int | None:
        """Última rodada (por padrão ignora `planned` de dry-run)."""
        where = "" if include_planned else " AND r.status <> 'planned'"
        if scope_name:
            row = self.conn.execute(
                "SELECT r.id FROM runs r JOIN scopes s ON s.id = r.scope_id "
                f"WHERE s.name = ?{where} ORDER BY r.id DESC LIMIT 1",
                (scope_name,),
            ).fetchone()
        else:
            row = self.conn.execute(
                f"SELECT r.id FROM runs r WHERE 1=1{where} ORDER BY r.id DESC LIMIT 1"
            ).fetchone()
        return int(row["id"]) if row and row["id"] is not None else None

    def previous_run_id(self, run_id: int) -> int | None:
        """Rodada anterior do mesmo escopo **com dado**.

        Ignora dry-run (`planned`) e rodada que falhou antes de coletar (`failed`, ex.:
        gate de DNS reprovado): usar uma dessas como base faria a comparação seguinte
        mostrar tudo como "novo", que é o oposto de diff útil.
        """
        row = self.conn.execute(
            "SELECT r2.id FROM runs r1 JOIN runs r2 "
            "ON r2.scope_id = r1.scope_id AND r2.id < r1.id "
            "AND r2.status NOT IN ('planned', 'failed') "
            "WHERE r1.id = ? ORDER BY r2.id DESC LIMIT 1",
            (run_id,),
        ).fetchone()
        return int(row["id"]) if row else None

    def reset_exclusions(self, root_domains: Sequence[str] | None = None) -> int:
        """Limpa `entities.exclusion_reason` antes de uma nova rodada.

        A exclusão é um veredito **por rodada** (wildcard mudou, host saiu do escopo,
        supressão expirou...). Se persistisse, o ativo deixaria de ser coletado nas
        rodadas seguintes e apareceria como 'desaparecido' — falso positivo grave.
        O histórico por rodada fica nas observações (`attribute = 'excluded'`).

        `root_domains` limita o reset ao escopo da rodada: num banco com vários escopos,
        não se mexe no veredito dos outros.
        """
        if root_domains:
            marks = ",".join("?" * len(root_domains))
            cur = self.conn.execute(
                f"UPDATE entities SET exclusion_reason = NULL "
                f"WHERE exclusion_reason IS NOT NULL AND root_domain IN ({marks})",
                tuple(root_domains),
            )
        else:
            cur = self.conn.execute(
                "UPDATE entities SET exclusion_reason = NULL WHERE exclusion_reason IS NOT NULL"
            )
        self.conn.commit()
        return cur.rowcount or 0

    def list_runs(self, limit: int = 50) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT run_id, status, started_at, finished_at, scope_name, "
                "authorization_ref, entities_present, entities_new, observations "
                "FROM v_run_summary ORDER BY run_id DESC LIMIT ?",
                (limit,),
            )
        )

    def set_tool_versions(self, run_id: int, versions: dict[str, Any]) -> None:
        self.conn.execute(
            "UPDATE runs SET tool_versions_json = ? WHERE id = ?",
            (json.dumps(versions, sort_keys=True), run_id),
        )

    # ================================================================= entidades

    def upsert_entity(
        self,
        entity_key: str,
        entity_type: str,
        label: str,
        *,
        root_domain: str | None = None,
        run_id: int,
    ) -> None:
        now = utcnow()
        self.conn.execute(
            "INSERT INTO entities(entity_key, entity_type, label, root_domain, "
            "first_seen_run, last_seen_run, first_seen_at, last_seen_at) "
            "VALUES (?,?,?,?,?,?,?,?) "
            "ON CONFLICT(entity_key) DO UPDATE SET "
            "  label = excluded.label, "
            "  root_domain = COALESCE(entities.root_domain, excluded.root_domain), "
            "  last_seen_run = MAX(entities.last_seen_run, excluded.last_seen_run), "
            "  last_seen_at = excluded.last_seen_at",
            (entity_key, entity_type, label, root_domain, run_id, run_id, now, now),
        )

    def backfill_root_domains(self) -> int:
        """Preenche `root_domain` nulo usando o resolvedor do escopo.

        Sem isso, hosts descobertos por DNS (e não por enumeração) ficam órfãos de
        domínio-raiz e o relatório os agrupa em `(sem domínio-raiz)`.
        """
        if self.root_domain_fn is None:
            return 0
        rows = self.conn.execute(
            "SELECT entity_key, label, entity_type FROM entities WHERE root_domain IS NULL"
        ).fetchall()
        updates: list[tuple[str, str]] = []
        for row in rows:
            label, etype = row["label"], row["entity_type"]
            if etype == "domain":
                updates.append((label, row["entity_key"]))
            elif etype == "host":
                updates.append((self.root_domain_fn(label), row["entity_key"]))
            elif etype == "endpoint":
                # o label do endpoint carrega porta e caminho: o domínio-raiz é do HOST
                host, _porta, _caminho = split_endpoint(label)
                if host:
                    updates.append((self.root_domain_fn(host), row["entity_key"]))
        if updates:
            self.conn.executemany(
                "UPDATE entities SET root_domain = ? WHERE entity_key = ?", updates
            )
            self.conn.commit()
        return len(updates)

    def entity_exists(self, entity_key: str) -> bool:
        return (
            self.conn.execute(
                "SELECT 1 FROM entities WHERE entity_key = ?", (entity_key,)
            ).fetchone()
            is not None
        )

    def attribute_seen_in_run(self, run_id: int, entity_key: str, attribute: str) -> bool:
        """O atributo foi observado NESTA rodada? Critério POR RODADA (invariante 14).

        Diferente de `entity_exists` (existência GLOBAL na tabela `entities`, estado
        mutável): um nome conhecido de rodada antiga não foi medido nesta rodada, e
        medi-lo é responsabilidade da rodada corrente.
        """
        return (
            self.conn.execute(
                "SELECT 1 FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = ?",
                (run_id, entity_key, attribute),
            ).fetchone()
            is not None
        )

    # Fontes de descoberta que atuam DEPOIS do dnsx na fila linear: o nome que elas
    # propõem não tem medição de DNS a menos que a fase de fechamento o resolva (D85).
    # `katana:` é prefixo (katana:crawl / katana:published): host alcançado pelo crawl.
    DISCOVERY_SOURCES = ("tlsx:san", "dnssec_walk", "ptr", "gau:wayback")

    def discovery_pending(self, run_id: int) -> list[str]:
        """Hosts descobertos tarde nesta rodada e AINDA SEM medição de DNS nela.

        É a fila da fase de fechamento do ciclo de descoberta (`_close_discovery`):
        nomes de SAN de certificado, caminhada NSEC, promoção de PTR, wayback (quando o
        dnsx não rodou) e host alcançado pelo crawl. Filtros: entidade `host` não
        excluída, e **sem** `dns_status` nesta rodada — critério por rodada, não a
        existência global da entidade (§6.21/invariante 14).
        """
        sql = (
            "SELECT DISTINCT e.label AS label FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
            "AND ((o.attribute = 'source' AND (o.value IN (%s) OR o.value LIKE 'katana:%%')) "
            "     OR (o.attribute = 'flag' AND o.value = 'san_discovered')) "
            "AND o.entity_key NOT IN (SELECT entity_key FROM run_observations "
            "                         WHERE run_id = ? AND attribute = 'dns_status') "
            "ORDER BY e.label"
        ) % ",".join("?" * len(self.DISCOVERY_SOURCES))
        params: tuple = (run_id, *self.DISCOVERY_SOURCES, run_id)
        return sorted({row["label"] for row in self.conn.execute(sql, params) if row["label"]})

    def get_entity(self, entity_key: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM entities WHERE entity_key = ?", (entity_key,)
        ).fetchone()

    def find_entities(self, term: str, limit: int = 50) -> list[sqlite3.Row]:
        """Busca por entity_key ou label (substring)."""
        like = f"%{term}%"
        return list(
            self.conn.execute(
                "SELECT * FROM entities WHERE entity_key LIKE ? OR label LIKE ? "
                "ORDER BY last_seen_run DESC, label LIMIT ?",
                (like, like, limit),
            )
        )

    def mark_exclusion(self, entity_key: str, reason: str | None) -> None:
        self.conn.execute(
            "UPDATE entities SET exclusion_reason = ? WHERE entity_key = ?",
            (reason, entity_key),
        )

    def entities_for_run(
        self,
        run_id: int,
        *,
        types: Sequence[str] | None = None,
        clean_only: bool = True,
    ) -> list[sqlite3.Row]:
        sql = [
            "SELECT * FROM entities WHERE first_seen_run <= ? AND last_seen_run >= ? "
        ]
        params: list[Any] = [run_id, run_id]
        if clean_only:
            sql.append("AND exclusion_reason IS NULL ")
        if types:
            sql.append("AND entity_type IN (%s) " % ",".join("?" * len(types)))
            params.extend(types)
        sql.append("ORDER BY entity_type, label")
        return list(self.conn.execute("".join(sql), params))

    def run_presence(self, run_id: int, *, attributes: Sequence[str] | None = None) -> dict[str, set[str]]:
        """Presença por rodada: `entity_key -> {attribute}` (ou valores `attr=value`)."""
        out: dict[str, set[str]] = {}
        sql = "SELECT entity_key, attribute FROM run_observations WHERE run_id = ?"
        params: list[Any] = [run_id]
        if attributes:
            sql += " AND attribute IN (%s)" % ",".join("?" * len(attributes))
            params.extend(attributes)
        for row in self.conn.execute(sql, params):
            out.setdefault(row["entity_key"], set()).add(row["attribute"])
        return out

    # ================================================================= observações

    def observe(
        self,
        run_id: int,
        entity_key: str,
        entity_type: str,
        attribute: str,
        value: Any,
        *,
        label: str | None = None,
        root_domain: str | None = None,
        tool_run_id: int | None = None,
        origin: str = "derive",
        derivation: str | None = None,
    ) -> bool:
        """Registra um fato da rodada. Retorna True se era novo nesta rodada.

        `origin`: `collect` (veio de ferramenta, imutável, append-only) ou `derive`
        (calculado por normalize/classify/annotate — pode ser substituído). É deduzido
        automaticamente quando `tool_run_id` está presente (migração 0004).
        """
        text = self._normalize_value(value)
        if text is None:
            return False
        text = self.truncated_value(text)
        attribute = str(attribute)
        if tool_run_id is not None:
            origin = "collect"   # tem dono: veio de uma ferramenta
        origin = origin if origin in ("collect", "derive") else "derive"
        if not self.entity_exists(entity_key):
            etype, fallback_label = split_key(entity_key)
            etype = entity_type or etype or "unknown"
            resolved_root = root_domain
            if resolved_root is None and self.root_domain_fn is not None:
                resolved_root = fallback_label if etype == "domain" else self.root_domain_fn(fallback_label)
            self.upsert_entity(
                entity_key,
                etype,
                label or fallback_label,
                root_domain=resolved_root,
                run_id=run_id,
            )
        cur = self.conn.execute(
            "INSERT OR IGNORE INTO run_observations"
            "(run_id, entity_key, attribute, value, tool_run_id, observed_at, origin, derivation) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (run_id, entity_key, attribute, text, tool_run_id, utcnow(), origin, derivation),
        )
        if cur.rowcount == 0:
            return False  # já observado nesta rodada
        self._advance_history(run_id, entity_key, attribute, text, origin, derivation)
        self.conn.execute(
            "UPDATE entities SET last_seen_run = MAX(last_seen_run, ?), last_seen_at = ? "
            "WHERE entity_key = ?",
            (run_id, utcnow(), entity_key),
        )
        return True

    def observe_many(
        self,
        run_id: int,
        observations: Iterable[Observation],
        *,
        tool_run_id: int | None = None,
        derivation: str | None = None,
    ) -> int:
        count = 0
        for entity_key, entity_type, label, attribute, value in observations:
            if self.observe(
                run_id,
                entity_key,
                entity_type,
                attribute,
                value,
                label=label,
                tool_run_id=tool_run_id,
                derivation=derivation,
            ):
                count += 1
        return count

    def replace_derived(self, run_id: int, derivation: str) -> int:
        """Apaga as observações DERIVADAS desta derivação na rodada (recálculo, não histórico).

        Nunca toca em fato coletado. Chame `rebuild_history()` depois: o histórico de
        vigência é cálculo sobre `run_observations` e precisa acompanhar a substituição.
        """
        cur = self.conn.execute(
            "DELETE FROM run_observations WHERE run_id = ? AND derivation = ? "
            "AND origin = 'derive'",
            (run_id, derivation),
        )
        self.conn.commit()
        return cur.rowcount or 0

    def _advance_history(
        self,
        run_id: int,
        entity_key: str,
        attribute: str,
        value: str,
        origin: str = "derive",
        derivation: str | None = None,
    ) -> None:
        """Abre/estende o span de vigência de um VALOR (atributos são multivalorados).

        Nada é encerrado aqui: quem encerra é `close_absent`, ao final da rodada, para o
        valor que não foi observado. Assim `a`, `ns`, `tech`, `tls_san`... mantêm todos
        os valores vigentes, e a troca de valor continua aparecendo como encerramento.
        """
        now = utcnow()
        current = self.conn.execute(
            "SELECT id FROM attribute_history "
            "WHERE entity_key = ? AND attribute = ? AND value = ? AND is_current = 1",
            (entity_key, attribute, value),
        ).fetchone()
        if current is not None:
            self.conn.execute(
                "UPDATE attribute_history SET last_seen_run = ?, last_seen_at = ?, "
                "times_seen = times_seen + 1 WHERE id = ?",
                (run_id, now, current["id"]),
            )
            return
        self.conn.execute(
            "INSERT INTO attribute_history(entity_key, attribute, value, first_seen_run, "
            "last_seen_run, first_seen_at, last_seen_at, valid_from_run, is_current, "
            "origin, derivation) VALUES (?,?,?,?,?,?,?,?,1,?,?)",
            (entity_key, attribute, value, run_id, run_id, now, now, run_id, origin, derivation),
        )

    def recompute_entity_lifetimes(self) -> int:
        """Recalcula `first_seen_run`/`last_seen_run` das entidades a partir das observações.

        Também é derivado: se uma rodada foi removida (dados inválidos) ou uma observação
        foi reinserida, a vida da entidade precisa acompanhar `run_observations`.
        """
        cur = self.conn.execute(
            "UPDATE entities SET "
            "  first_seen_run = COALESCE((SELECT MIN(o.run_id) FROM run_observations o "
            "                             WHERE o.entity_key = entities.entity_key), first_seen_run), "
            "  last_seen_run  = COALESCE((SELECT MAX(o.run_id) FROM run_observations o "
            "                             WHERE o.entity_key = entities.entity_key), last_seen_run)"
        )
        self.conn.commit()
        return cur.rowcount or 0

    def rebuild_history(self, logger: logging.Logger | None = None) -> dict[str, int]:
        """Reconstrói `attribute_history` por replay determinístico de `run_observations`.

        `run_observations` é a verdade por rodada: a história de vigência é *derivada*
        dela. Serve para reparar dados gravados antes de uma mudança de regra
        (ex.: migração 0003) e como verificação de consistência.
        """
        log_ = logger or self.log
        runs = list(self.conn.execute("SELECT id, status FROM runs ORDER BY id"))
        self.conn.execute("DELETE FROM attribute_history")
        total = 0
        for run in runs:
            run_id = run["id"]
            rows = self.conn.execute(
                "SELECT entity_key, attribute, value, MIN(observed_at) AS first_at, "
                "       MAX(observed_at) AS last_at, COUNT(*) AS n, "
                "       MAX(origin) AS origin, MAX(derivation) AS derivation "
                "FROM run_observations WHERE run_id = ? "
                "GROUP BY entity_key, attribute, value",
                (run_id,),
            ).fetchall()
            for row in rows:
                current = self.conn.execute(
                    "SELECT id, times_seen FROM attribute_history "
                    "WHERE entity_key = ? AND attribute = ? AND value = ? AND is_current = 1",
                    (row["entity_key"], row["attribute"], row["value"]),
                ).fetchone()
                if current is not None:
                    self.conn.execute(
                        "UPDATE attribute_history SET last_seen_run = ?, last_seen_at = ?, "
                        "times_seen = times_seen + ? WHERE id = ?",
                        (run_id, row["last_at"], row["n"], current["id"]),
                    )
                else:
                    self.conn.execute(
                        "INSERT INTO attribute_history(entity_key, attribute, value, "
                        "first_seen_run, last_seen_run, first_seen_at, last_seen_at, "
                        "valid_from_run, is_current, times_seen, origin, derivation) "
                        "VALUES (?,?,?,?,?,?,?,?,1,?,?,?)",
                        (
                            row["entity_key"], row["attribute"], row["value"],
                            run_id, run_id, row["first_at"], row["last_at"], run_id, row["n"],
                            row["origin"] or "derive", row["derivation"],
                        ),
                    )
                total += 1
            partial = self.conn.execute(
                "SELECT 1 FROM run_observations WHERE run_id = ? "
                "AND attribute = 'history_coverage' AND value = 'partial' LIMIT 1",
                (run_id,),
            ).fetchone()
            if run["status"] == "done" and not partial:
                self.close_absent(run_id)
        self.conn.commit()
        spans = self.conn.execute("SELECT COUNT(*) c FROM attribute_history").fetchone()["c"]
        entities = self.recompute_entity_lifetimes()
        log_.info(
            "história reconstruída: %d rodadas, %d pares (entidade, atributo, valor) -> %d spans "
            "| %d entidade(s) com vida recalculada",
            len(runs),
            total,
            spans,
            entities,
        )
        return {"runs": len(runs), "pairs": total, "spans": int(spans), "entities": entities}

    def close_absent(self, run_id: int) -> int:
        """Encerra ausências apenas do escopo que produziu a última observação."""
        cur = self.conn.execute(
            "UPDATE attribute_history SET is_current = 0, valid_to_run = ? "
            "WHERE is_current = 1 AND valid_from_run < ? "
            "AND EXISTS (SELECT 1 FROM runs previous_run JOIN runs current_run "
            "ON current_run.id = ? AND current_run.scope_id = previous_run.scope_id "
            "AND current_run.scope_hash = previous_run.scope_hash "
            "WHERE previous_run.id = attribute_history.last_seen_run) AND NOT EXISTS ("
            "  SELECT 1 FROM run_observations o WHERE o.run_id = ? "
            "    AND o.entity_key = attribute_history.entity_key "
            "    AND o.attribute = attribute_history.attribute "
            "    AND o.value = attribute_history.value)",
            (run_id, run_id, run_id, run_id),
        )
        return cur.rowcount or 0

    def current_attributes(self, entity_key: str) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for row in self.conn.execute(
            "SELECT attribute, value FROM attribute_history "
            "WHERE entity_key = ? AND is_current = 1 ORDER BY attribute, value",
            (entity_key,),
        ):
            out.setdefault(row["attribute"], []).append(row["value"])
        return out

    def values_for(self, run_id: int, attribute: str) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for row in self.conn.execute(
            "SELECT entity_key, value FROM run_observations "
            "WHERE run_id = ? AND attribute = ?",
            (run_id, attribute),
        ):
            out.setdefault(row["entity_key"], set()).add(row["value"])
        return out

    # ================================================================= wildcard/supressão

    def record_wildcard_zone(
        self,
        run_id: int,
        domain: str,
        *,
        ips: Iterable[str],
        cnames: Iterable[str],
        labels: Iterable[str],
        probed: int,
    ) -> None:
        ip_list = sorted(set(ips))
        cname_list = sorted(set(cnames))
        self.conn.execute(
            "INSERT INTO wildcard_zones(domain, run_id, ips_json, cnames_json, "
            "sample_labels_json, resolved_count, probed_count, detected_at) "
            "VALUES (?,?,?,?,?,?,?,?) "
            "ON CONFLICT(domain, run_id) DO UPDATE SET ips_json=excluded.ips_json, "
            "cnames_json=excluded.cnames_json, resolved_count=excluded.resolved_count",
            (
                domain,
                run_id,
                json.dumps(ip_list),
                json.dumps(cname_list),
                json.dumps(sorted(labels)),
                max(len(ip_list), len(cname_list)),
                probed,
                utcnow(),
            ),
        )

    def wildcard_zones(self, run_id: int) -> dict[str, dict[str, Any]]:
        """Dados brutos das zonas sondadas (inclui zonas em que NÃO há wildcard)."""
        out: dict[str, dict[str, Any]] = {}
        for row in self.conn.execute(
            "SELECT * FROM wildcard_zones WHERE run_id = ?", (run_id,)
        ):
            out[row["domain"]] = {
                "ips": set(json.loads(row["ips_json"] or "[]")),
                "cnames": set(json.loads(row["cnames_json"] or "[]")),
                "resolved": int(row["resolved_count"] or 0),
                "probed": int(row["probed_count"] or 0),
                "labels": json.loads(row["sample_labels_json"] or "[]"),
            }
        return out

    def detected_wildcard_domains(self, run_id: int) -> set[str]:
        """Domínios em que o wildcard foi CONFIRMADO nesta rodada.

        Baseado na observação `wildcard_detected`, não no mero fato de a zona ter sido
        sondada — senão o relatório anuncia wildcard onde não existe.
        """
        rows = self.conn.execute(
            "SELECT entity_key FROM run_observations WHERE run_id = ? "
            "AND attribute = 'wildcard_detected' AND value = '1'",
            (run_id,),
        )
        return {row["entity_key"].split(":", 1)[-1] for row in rows}

    def add_suppression(
        self,
        pattern: str,
        reason: str,
        *,
        attribute: str | None = None,
        expires_at: str | None = None,
        created_by: str | None = None,
    ) -> int:
        cur = self.conn.execute(
            "INSERT INTO suppressions(pattern, attribute, reason, created_at, expires_at, created_by) "
            "VALUES (?,?,?,?,?,?)",
            (pattern, attribute, reason, utcnow(), expires_at, created_by),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def suppressions(self, *, active_only: bool = True) -> list[sqlite3.Row]:
        sql = "SELECT * FROM suppressions"
        if active_only:
            sql += " WHERE expires_at IS NULL OR expires_at > datetime('now')"
        return list(self.conn.execute(sql))

    # ================================================================= estatísticas

    def run_hosts(
        self, run_id: int, *, scope=None, clean_only: bool = True
    ) -> list[str]:
        """Hosts **observados nesta rodada** (a verdade é `run_observations`).

        Preferir isto a `entities.last_seen_run >= run_id`: a coluna de vida da entidade
        é estado derivado/mutável e pode ser empurrada para frente por um passo posterior
        (ex.: um alvo descartado), fazendo a rodada seguinte mirar host de outro escopo.
        """
        sql = (
            "SELECT DISTINCT e.label AS label FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND e.entity_type = 'host' "
        )
        if clean_only:
            sql += "AND e.exclusion_reason IS NULL "
        labels = {row["label"] for row in self.conn.execute(sql, (run_id,)) if row["label"]}
        if scope is not None:
            labels = {label for label in labels if scope.domain_in_scope(label)}
        return sorted(labels)

    def run_ips(self, run_id: int, *, scope=None, ipv4_only: bool = True) -> list[str]:
        """IPs **observados nesta rodada** (de A/AAAA), opcionalmente só os do escopo.

        Varredura de porta só pode receber IP assim: observado agora e dentro de CIDR
        declarado. `scope` aqui é o filtro de CIDR (não de domínio).
        """
        rows = self.conn.execute(
            "SELECT DISTINCT o.value AS ip FROM run_observations o "
            "WHERE o.run_id = ? AND o.attribute IN ('a', 'aaaa')",
            (run_id,),
        )
        ips: list[str] = []
        for row in rows:
            ip = row["ip"]
            if not ip:
                continue
            if ipv4_only and ":" in ip:
                continue
            if scope is not None:
                try:
                    if not scope.ip_in_scope(ip):
                        continue
                except ValueError:
                    continue
            ips.append(ip)
        return sorted(set(ips))

    def services_for_run(self, run_id: int) -> list[tuple[str, int]]:
        """`(ip, porta)` descobertos por varredura nesta rodada (entidades `service:`)."""
        rows = self.conn.execute(
            "SELECT o.entity_key AS entity_key, o.value AS port FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND o.attribute = 'state' AND o.value = 'open' "
            "AND e.entity_type = 'service'",
            (run_id,),
        )
        out: list[tuple[str, int]] = []
        for row in rows:
            _etype, label = split_key(row["entity_key"])
            ip, _, rest = label.partition(":")
            port = rest.split("/")[0]
            try:
                out.append((ip, int(port)))
            except ValueError:
                continue
        return sorted(set(out))

    def services_nao_identificados(self, run_id: int, *, days: int = 7) -> list[tuple[str, int]]:
        """Serviços abertos de rodadas recentes que ficaram SEM `product`/`version`.

        Por que existe: o passo `nmap -sV` só olhava os serviços descobertos NA MESMA rodada. Como
        a varredura por bloco não re-sonda o bloco dentro da janela de reuso (7 dias), um serviço
        achado e não identificado (aconteceu: `203.0.113.166:445` respondeu `syn-ack` uma vez e não
        voltou) ficava **uma semana** sem ninguém tentar de novo. Aqui ele entra na fila, e o
        marcador (`nmap_identify_attempt`) evita retentar a cada rodada.
        """
        desde = (datetime.now(timezone.utc) - timedelta(days=int(days))).isoformat()
        rows = self.conn.execute(
            "SELECT s.entity_key AS entity_key, MAX(r.started_at) AS visto FROM run_observations s "
            "JOIN runs r ON r.id = s.run_id "
            "WHERE s.attribute = 'state' AND s.value = 'open' AND r.started_at >= ? "
            "AND s.entity_key LIKE 'service:%' "
            "AND s.entity_key NOT IN ("
            "  SELECT entity_key FROM run_observations WHERE attribute = 'product'"
            ") AND s.entity_key NOT IN ("
            "  SELECT entity_key FROM run_observations WHERE attribute = 'nmap_identify_attempt' "
            "  AND run_id != ?"
            ") GROUP BY s.entity_key",
            (desde, run_id),
        ).fetchall()
        out: list[tuple[str, int]] = []
        for row in rows:
            _etype, label = split_key(row["entity_key"])
            ip, _, rest = label.partition(":")
            try:
                out.append((ip, int(rest.split("/")[0])))
            except ValueError:
                continue
        return sorted(set(out))

    def resolved_hosts(self, run_id: int, scope=None) -> list[str]:
        """Hosts do escopo que **resolveram** (têm A/AAAA/CNAME) nesta rodada.

        Passos de rede (HTTP/TLS) só devem receber estes: host sem resolução não tem
        onde conectar, e insistir nele só gasta timeout (uma rodada real durou 10 min
        em vez de 5 por causa disso).

        `scope` filtra por escopo no lado Python: um banco com vários escopos não pode
        vazar alvo de um escopo para a rodada de outro.
        """
        rows = self.conn.execute(
            "SELECT DISTINCT e.label AS label FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
            "AND o.attribute IN ('a', 'aaaa', 'cname')",
            (run_id,),
        )
        labels = {row["label"] for row in rows if row["label"]}
        if scope is not None:
            labels = {label for label in labels if scope.domain_in_scope(label)}
        return sorted(labels)

    def addressed_hosts(self, run_id: int, scope=None) -> list[str]:
        """Hosts do escopo com **A ou AAAA** nesta rodada — a *camada de endereço*.

        Existe para que um passo que só precisa de endereço (TLS/certificado) não
        dependa do sucesso de um passo de outra natureza (HTTP). Dependência por
        camada lógica, não pelo "último passo que deu certo".
        """
        rows = self.conn.execute(
            "SELECT DISTINCT e.label AS label FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
            "AND o.attribute IN ('a', 'aaaa')",
            (run_id,),
        )
        labels = {row["label"] for row in rows if row["label"]}
        if scope is not None:
            labels = {label for label in labels if scope.domain_in_scope(label)}
        return sorted(labels)

    def recent_probed_endpoints(self, attribute: str, days: int) -> set[str]:
        """Endpoints já medidos por `attribute` dentro da janela (retomada em lotes).

        Mesmo desenho dos blocos da varredura de porta: o passo mede um lote por rodada e
        a rodada seguinte continua de onde parou, em vez de repetir tudo.
        """
        if int(days) <= 0:
            return set()
        cutoff = datetime.now(timezone.utc) - timedelta(days=int(days))
        rows = self.conn.execute(
            "SELECT value, MAX(observed_at) AS last_at FROM run_observations "
            "WHERE attribute = ? GROUP BY value",
            (attribute,),
        )
        out: set[str] = set()
        for row in rows:
            try:
                quando = datetime.fromisoformat(str(row["last_at"]))
            except (TypeError, ValueError):
                continue
            if quando.tzinfo is None:
                quando = quando.replace(tzinfo=timezone.utc)
            if quando >= cutoff:
                out.add(row["value"])
        return out

    def recent_scan_blocks(self, days: int) -> set[str]:
        """Blocos de varredura já cobertos nos últimos `days` dias.

        É o que torna a varredura de espaço declarado **incremental e retomável**: uma
        rodada interrompida continua de onde parou, e a varredura rotaciona em vez de
        repetir todo o espaço a cada rodada.
        """
        if int(days) <= 0:
            return set()
        cutoff = datetime.now(timezone.utc) - timedelta(days=int(days))
        rows = self.conn.execute(
            # blocos da VARREDURA por bloco (a unidade de retomada)
            "SELECT value, MAX(observed_at) AS last_at FROM run_observations "
            "WHERE attribute = 'nmap_sweep_block_done_v2' GROUP BY value"
        )
        out: set[str] = set()
        for row in rows:
            try:
                when = datetime.fromisoformat(str(row["last_at"]))
            except (TypeError, ValueError):
                continue
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            if when >= cutoff:
                out.add(row["value"])
        return out

    def hosts_with_flag(self, run_id: int, flag: str, *, resolve_missing_dns: bool = False) -> list[str]:
        """Labels de hosts marcados com `flag` nesta rodada.

        `resolve_missing_dns=True` devolve só os que ainda **não** têm `dns_status`
        na rodada — usado para a passada extra de DNS sobre nomes vindos de certificado.
        """
        sql = (
            "SELECT DISTINCT e.label AS label FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND o.attribute = 'flag' AND o.value = ? "
            "AND e.exclusion_reason IS NULL "
        )
        if resolve_missing_dns:
            sql += (
                "AND o.entity_key NOT IN (SELECT entity_key FROM run_observations "
                "WHERE run_id = ? AND attribute = 'dns_status') "
            )
            params: tuple = (run_id, flag, run_id)
        else:
            params = (run_id, flag)
        return sorted(row["label"] for row in self.conn.execute(sql, params))

    def run_stats(self, run_id: int) -> dict[str, Any]:
        stats: dict[str, Any] = {}
        stats["observations"] = self.conn.execute(
            "SELECT COUNT(*) c FROM run_observations WHERE run_id = ?", (run_id,)
        ).fetchone()["c"]
        # Invariante 14 também no resumo: 'entidades presentes' de uma rodada são as
        # OBSERVADAS nela (run_observations), nunca o span de ciclo de vida de entities
        # (estado mutável: metadado de uma rodada posterior avançava last_seen_run e
        # incluía a entidade no resumo de rodadas que nunca a viram — caso da r. 33).
        stats["entities"] = self.conn.execute(
            "SELECT COUNT(DISTINCT o.entity_key) c FROM run_observations o WHERE o.run_id = ?",
            (run_id,),
        ).fetchone()["c"]
        stats["by_type"] = {
            row["entity_type"]: row["c"]
            for row in self.conn.execute(
                "SELECT e.entity_type, COUNT(DISTINCT o.entity_key) c "
                "FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
                "WHERE o.run_id = ? GROUP BY 1",
                (run_id,),
            )
        }
        stats["excluded"] = {
            row["exclusion_reason"]: row["c"]
            for row in self.conn.execute(
                "SELECT exclusion_reason, COUNT(*) c FROM entities "
                "WHERE last_seen_run >= ? AND exclusion_reason IS NOT NULL GROUP BY 1",
                (run_id,),
            )
        }
        stats["carryover"] = {
            row["attribute"].removeprefix("carryover_"): row["value"]
            for row in self.conn.execute(
                "SELECT attribute, value FROM run_observations "
                "WHERE run_id = ? AND attribute LIKE 'carryover_%'",
                (run_id,),
            )
        }
        stats["by_root_domain"] = {
            row["root_domain"]: row["c"]
            for row in self.conn.execute(
                "SELECT COALESCE(root_domain,'(sem)') root_domain, COUNT(*) c FROM entities "
                "WHERE entity_type = 'host' AND exclusion_reason IS NULL "
                "AND last_seen_run >= ? AND first_seen_run <= ? GROUP BY 1 ORDER BY 2 DESC",
                (run_id, run_id),
            )
        }
        stats["dns_records"] = {
            row["attribute"]: row["c"]
            for row in self.conn.execute(
                "SELECT attribute, COUNT(*) c FROM run_observations "
                "WHERE run_id = ? AND attribute IN "
                "('a','aaaa','cname','ns','mx','txt','soa','caa') GROUP BY 1 ORDER BY 2 DESC",
                (run_id,),
            )
        }
        stats["dns_status"] = {
            row["value"]: row["c"]
            for row in self.conn.execute(
                "SELECT value, COUNT(*) c FROM run_observations "
                "WHERE run_id = ? AND attribute = 'dns_status' GROUP BY 1",
                (run_id,),
            )
        }
        stats["tool_runs"] = {
            row["status"]: row["c"]
            for row in self.conn.execute(
                "SELECT status, COUNT(*) c FROM tool_runs WHERE run_id = ? GROUP BY 1",
                (run_id,),
            )
        }
        return stats

    def tool_runs_for(self, run_id: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT * FROM tool_runs WHERE run_id = ? ORDER BY id", (run_id,)
            )
        )

    # pior primeiro: o status agregado de uma etapa é o do pior caso
    _STATUS_ORDEM = {
        "ok": 0,
        "planned": 1,
        "skipped": 2,
        "interrupted": 3,
        "done_with_errors": 4,
        "denied": 5,
        "stalled": 6,
        "timeout": 7,
        "error": 8,
    }

    def tool_runs_aggregated(self, run_id: int) -> list[dict]:
        """Uma linha por ETAPA — invocação múltipla (bloco/lote) não pode virar N linhas.

        A varredura por bloco cria **uma invocação por bloco**: 1.648 numa rodada full. O
        relatório e o audit liam cada uma como se fosse uma etapa — o que torna o relatório
        ilegível e faz o audit julgar 1.648 "etapas" em vez de uma. Aqui entradas, saídas e
        duração somam, e o status agregado é o **pior** (um bloco com erro não pode ficar
        escondido atrás de 1.647 blocos bons).

        A proveniência **por invocação** continua em `tool_runs` — é lá que se audita o
        `argv` de cada bloco, e o `stdout_sha256` de cada um. Por isso `stdout_sha256` só é
        preenchido quando há UMA invocação (com muitas, o hash de uma não representa a etapa).
        """
        agregados: dict[str, dict] = {}
        for linha in self.tool_runs_for(run_id):
            step = str(linha["step"])
            item = agregados.get(step)
            if item is None:
                item = agregados[step] = {
                    "step": step,
                    "tool": linha["tool"],
                    "tool_version": linha["tool_version"],
                    "tier": linha["tier"],
                    "status": linha["status"],
                    "error": linha["error"],
                    "argv_json": linha["argv_json"],
                    "input_count": 0,
                    "stdout_lines": 0,
                    "duration_ms": 0,
                    "stdout_sha256": linha["stdout_sha256"],
                    "stdout_path": linha["stdout_path"],
                    "invocations": 0,
                    "first_id": linha["id"],
                }
            item["invocations"] += 1
            item["input_count"] += int(linha["input_count"] or 0)
            item["stdout_lines"] += int(linha["stdout_lines"] or 0)
            item["duration_ms"] += int(linha["duration_ms"] or 0)
            if not item["tool_version"]:
                item["tool_version"] = linha["tool_version"]
            if not item["error"]:
                item["error"] = linha["error"]
            pior = self._STATUS_ORDEM.get(str(item["status"]), 0)
            novo = self._STATUS_ORDEM.get(str(linha["status"]), 0)
            if novo > pior:
                item["status"] = linha["status"]
        for item in agregados.values():
            if item["invocations"] > 1:
                # com N invocações, hash/caminho de UMA não representa a etapa
                item["stdout_sha256"] = None
                item["stdout_path"] = None
        return list(agregados.values())

    # ================================================================= helpers

    @staticmethod
    def _normalize_value(value: Any) -> str | None:
        if value is None:
            return None
        if isinstance(value, (list, tuple, set, dict)):
            value = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
        elif isinstance(value, bool):
            value = "1" if value else "0"
        elif not isinstance(value, str):
            value = str(value)
        text = value.strip()
        if not text:
            return None
        return text

    def truncated_value(self, value: str) -> str:
        limit = self.max_value_len
        if len(value) <= limit:
            return value
        return value[:limit] + "…[truncado]"
