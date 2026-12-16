"""Diff entre rodadas.

Implementado como diferença de conjuntos de observações por rodada (não como
comparação de arquivos): `run_observations` de A menos as de B, e vice-versa. É
exato e não depende da integridade do histórico SCD2.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any

from .store import Store

# ordem de relevância para relatório
ATTR_ORDER = [
    "a", "aaaa", "cname", "ns", "mx", "txt", "soa", "caa", "dns_status",
    "parent_domain", "source", "flag", "excluded", "scope", "role",
    "wildcard_detected", "wildcard_ip", "wildcard_cname", "has_subdomain",
]


@dataclass
class ValueDelta:
    entity_key: str
    label: str
    entity_type: str
    attribute: str
    value: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "entity": self.entity_key,
            "label": self.label,
            "type": self.entity_type,
            "attribute": self.attribute,
            "value": self.value,
        }


@dataclass
class ChangeDelta:
    """Mudança no CONJUNTO de valores de um atributo, numa entidade.

    Atributos como `ns`, `mx` e `a` são multivalorados: comparar valor-a-valor
    produziria conversões falsas (`ns1 -> ns2` e `ns2 -> ns1`). Por isso a mudança é
    expressa como valores removidos e adicionados.
    """

    entity_key: str
    label: str
    entity_type: str
    attribute: str
    removed: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)

    @property
    def single_swap(self) -> bool:
        """Troca 1-para-1: pode ser apresentada como `antes -> depois`."""
        return len(self.added) == 1 and len(self.removed) == 1

    @property
    def old(self) -> str | None:
        return self.removed[0] if self.single_swap else None

    @property
    def new(self) -> str | None:
        return self.added[0] if self.single_swap else None

    def describe(self) -> str:
        if self.single_swap:
            return f"{self.old} -> {self.new}"
        return (
            f"removidos=[{', '.join(self.removed) or '-'}] "
            f"adicionados=[{', '.join(self.added) or '-'}]"
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "entity": self.entity_key,
            "label": self.label,
            "attribute": self.attribute,
            "removed": self.removed,
            "added": self.added,
            "single_swap": self.single_swap,
        }


@dataclass
class DiffResult:
    run_from: int
    run_to: int
    scope_name: str = ""
    same_run: bool = False
    added_entities: list[ValueDelta] = field(default_factory=list)
    removed_entities: list[ValueDelta] = field(default_factory=list)
    added_values: list[ValueDelta] = field(default_factory=list)
    removed_values: list[ValueDelta] = field(default_factory=list)
    changed: list[ChangeDelta] = field(default_factory=list)
    history_opened: int = 0
    history_closed: int = 0
    observations_from: int = 0
    observations_to: int = 0

    def by_attribute(self, deltas: list[ValueDelta]) -> dict[str, list[ValueDelta]]:
        out: dict[str, list[ValueDelta]] = {}
        for delta in deltas:
            out.setdefault(delta.attribute, []).append(delta)
        return out

    @property
    def counts(self) -> dict[str, int]:
        return {
            "entidades_novas": len(self.added_entities),
            "entidades_removidas": len(self.removed_entities),
            "valores_novos": len(self.added_values),
            "valores_removidos": len(self.removed_values),
            "atributos_alterados": len(self.changed),
            "spans_abertos": self.history_opened,
            "spans_encerrados": self.history_closed,
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_from": self.run_from,
            "run_to": self.run_to,
            "scope": self.scope_name,
            "same_run": self.same_run,
            "counts": self.counts,
            "added_entities": [d.as_dict() for d in self.added_entities],
            "removed_entities": [d.as_dict() for d in self.removed_entities],
            "added_values": [d.as_dict() for d in self.added_values],
            "removed_values": [d.as_dict() for d in self.removed_values],
            "changed": [d.as_dict() for d in self.changed],
            "observations": {"from": self.observations_from, "to": self.observations_to},
        }


def _suppressed(store: Store, label: str, entity_key: str) -> bool:
    for row in store.suppressions():
        if fnmatch.fnmatch(label, row["pattern"]) or fnmatch.fnmatch(entity_key, row["pattern"]):
            return True
    return False


def diff_runs(store: Store, run_from: int, run_to: int) -> DiffResult:
    """Estado da rodada `run_from` versus `run_to`."""
    if run_from == run_to:
        return DiffResult(
            run_from=run_from, run_to=run_to, same_run=True, scope_name=_scope_name(store, run_to)
        )
    result = DiffResult(
        run_from=run_from, run_to=run_to, scope_name=_scope_name(store, run_to)
    )
    conn = store.conn
    result.observations_from = _count(conn, run_from)
    result.observations_to = _count(conn, run_to)

    meta = _entity_meta(conn, run_from, run_to)

    def make(entity_key: str, attribute: str, value: str) -> ValueDelta | None:
        info = meta.get(entity_key, {})
        label = info.get("label", entity_key.split(":", 1)[-1])
        if _suppressed(store, label, entity_key):
            return None
        return ValueDelta(
            entity_key, label, info.get("entity_type", "?"), attribute, value
        )

    common = """
        WITH a AS (SELECT entity_key, attribute, value FROM run_observations WHERE run_id = :a),
             b AS (SELECT entity_key, attribute, value FROM run_observations WHERE run_id = :b)
    """
    params = {"a": run_from, "b": run_to}

    # valores presentes só em B (novos) / só em A (desaparecidos)
    for row in conn.execute(
        common
        + " SELECT b.entity_key, b.attribute, b.value FROM b "
        "LEFT JOIN a ON a.entity_key = b.entity_key AND a.attribute = b.attribute "
        "AND a.value = b.value WHERE a.entity_key IS NULL",
        params,
    ):
        delta = make(row["entity_key"], row["attribute"], row["value"])
        if delta:
            result.added_values.append(delta)

    for row in conn.execute(
        common
        + " SELECT a.entity_key, a.attribute, a.value FROM a "
        "LEFT JOIN b ON b.entity_key = a.entity_key AND b.attribute = a.attribute "
        "AND b.value = a.value WHERE b.entity_key IS NULL",
        params,
    ):
        delta = make(row["entity_key"], row["attribute"], row["value"])
        if delta:
            result.removed_values.append(delta)

    # entidades inteiras novas / ausentes
    new_keys = {
        row["entity_key"]
        for row in conn.execute(
            common + " SELECT DISTINCT entity_key FROM b WHERE entity_key NOT IN "
            "(SELECT entity_key FROM a)",
            params,
        )
    }
    gone_keys = {
        row["entity_key"]
        for row in conn.execute(
            common + " SELECT DISTINCT entity_key FROM a WHERE entity_key NOT IN "
            "(SELECT entity_key FROM b)",
            params,
        )
    }
    seen_added: set[str] = set()
    seen_gone: set[str] = set()
    for delta in result.added_values:
        if delta.entity_key in new_keys and delta.entity_key not in seen_added:
            seen_added.add(delta.entity_key)
            result.added_entities.append(delta)
    for delta in result.removed_values:
        if delta.entity_key in gone_keys and delta.entity_key not in seen_gone:
            seen_gone.add(delta.entity_key)
            result.removed_entities.append(delta)

    # alterações no CONJUNTO de valores de um atributo (A trocou de IP, MX mudou,
    # entrou um NS novo...). Comparação por conjunto, não valor-a-valor.
    added_by_attr: dict[tuple[str, str], list[str]] = {}
    removed_by_attr: dict[tuple[str, str], list[str]] = {}
    for delta in result.added_values:
        added_by_attr.setdefault((delta.entity_key, delta.attribute), []).append(delta.value)
    for delta in result.removed_values:
        removed_by_attr.setdefault((delta.entity_key, delta.attribute), []).append(delta.value)

    for (entity_key, attribute) in sorted(
        set(added_by_attr) | set(removed_by_attr)
    ):
        added = sorted(added_by_attr.get((entity_key, attribute), []))
        removed = sorted(removed_by_attr.get((entity_key, attribute), []))
        if not added or not removed:
            continue  # adição ou remoção pura, já coberta acima
        info = meta.get(entity_key, {})
        label = info.get("label", entity_key.split(":", 1)[-1])
        if _suppressed(store, label, entity_key):
            continue
        result.changed.append(
            ChangeDelta(
                entity_key=entity_key,
                label=label,
                entity_type=info.get("entity_type", "?"),
                attribute=attribute,
                removed=removed,
                added=added,
            )
        )

    result.history_opened = conn.execute(
        "SELECT COUNT(*) c FROM attribute_history WHERE valid_from_run = ?", (run_to,)
    ).fetchone()["c"]
    result.history_closed = conn.execute(
        "SELECT COUNT(*) c FROM attribute_history WHERE valid_to_run = ?", (run_to,)
    ).fetchone()["c"]
    return result


def _count(conn, run_id: int) -> int:
    row = conn.execute(
        "SELECT COUNT(*) c FROM run_observations WHERE run_id = ?", (run_id,)
    ).fetchone()
    return int(row["c"])


def _scope_name(store: Store, run_id: int) -> str:
    try:
        return store.get_run(run_id)["scope_name"]
    except KeyError:
        return ""


def _entity_meta(conn, *run_ids: int) -> dict[str, dict[str, str]]:
    placeholders = ",".join("?" * len(run_ids))
    rows = conn.execute(
        f"SELECT DISTINCT e.entity_key, e.entity_type, e.label FROM entities e "
        f"WHERE e.entity_key IN ("
        f"  SELECT entity_key FROM run_observations WHERE run_id IN ({placeholders}))",
        tuple(run_ids),
    )
    return {
        row["entity_key"]: {
            "entity_type": row["entity_type"],
            "label": row["label"],
        }
        for row in rows
    }


def group_by_attribute(deltas: list[ValueDelta]) -> list[tuple[str, list[ValueDelta]]]:
    grouped: dict[str, list[ValueDelta]] = {}
    for delta in deltas:
        grouped.setdefault(delta.attribute, []).append(delta)
    order = {attr: i for i, attr in enumerate(ATTR_ORDER)}
    return sorted(
        grouped.items(), key=lambda item: (order.get(item[0], 99), item[0])
    )


def render_text(diff: DiffResult) -> str:
    """Resumo textual (CLI) do diff."""
    lines: list[str] = []
    if diff.same_run:
        lines.append(f"rodada {diff.run_to}: comparada com ela mesma (nada a mostrar)")
        return "\n".join(lines)
    lines.append(
        f"diff rodada {diff.run_from} -> {diff.run_to} (escopo '{diff.scope_name}')"
    )
    for key, value in diff.counts.items():
        lines.append(f"  {key:24s} {value}")
    if diff.added_entities:
        lines.append("")
        lines.append(f"  NOVOS ATIVOS ({len(diff.added_entities)}):")
        for delta in diff.added_entities[:25]:
            lines.append(f"    + {delta.label} [{delta.entity_type}] {delta.attribute}={delta.value}")
        if len(diff.added_entities) > 25:
            lines.append(f"    ... +{len(diff.added_entities) - 25} outros")
    if diff.removed_entities:
        lines.append("")
        lines.append(f"  ATIVOS DESAPARECIDOS ({len(diff.removed_entities)}):")
        for delta in diff.removed_entities[:25]:
            lines.append(f"    - {delta.label} [{delta.entity_type}]")
    if diff.changed:
        lines.append("")
        lines.append(f"  ATRIBUTOS QUE MUDARAM DE VALOR ({len(diff.changed)}):")
        for change in diff.changed[:25]:
            lines.append(f"    ~ {change.label} {change.attribute}: {change.describe()}")
    return "\n".join(lines)
