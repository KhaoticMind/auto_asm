-- 0001_init.sql — esquema canônico do ASM.
--
-- Princípios:
--   * run_observations  = verdade por rodada (append-only, presença/ausência exata)
--   * attribute_history = SCD2 lite (spans de presença consecutiva de um valor)
--   * tool_runs         = proveniência (tool, versão, argv, hash do input, hash do output bruto)
--   * exclusões são MARCADAS (exclusion_reason), nunca apagadas

-- ---------------------------------------------------------------- escopo/rodada

CREATE TABLE IF NOT EXISTS scopes (
    id                INTEGER PRIMARY KEY,
    name              TEXT    NOT NULL UNIQUE,
    authorization_ref TEXT,                      -- nº da ROE / autorização formal ('' = não autorizado)
    tier_max          INTEGER NOT NULL DEFAULT 1,
    definition_json   TEXT    NOT NULL,          -- definição integral do escopo (auditoria)
    definition_hash   TEXT    NOT NULL,
    created_at        TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id                 INTEGER PRIMARY KEY,
    scope_id           INTEGER NOT NULL REFERENCES scopes(id),
    status             TEXT    NOT NULL,          -- running|done|done_with_errors|failed|planned
    tier_max           INTEGER NOT NULL,
    started_at         TEXT    NOT NULL,
    finished_at        TEXT,
    config_hash        TEXT,
    tool_versions_json TEXT,
    notes              TEXT
);
CREATE INDEX IF NOT EXISTS ix_runs_scope ON runs(scope_id, id);

-- ---------------------------------------------------------------- proveniência

CREATE TABLE IF NOT EXISTS tool_runs (
    id            INTEGER PRIMARY KEY,
    run_id        INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    step          TEXT    NOT NULL,
    tool          TEXT    NOT NULL,
    tool_version  TEXT,
    argv_json     TEXT    NOT NULL,
    tier          INTEGER NOT NULL,
    input_count   INTEGER,
    input_sha256  TEXT,
    exit_code     INTEGER,
    status        TEXT    NOT NULL,               -- ok|error|timeout|denied|planned|skipped
    error         TEXT,
    started_at    TEXT    NOT NULL,
    finished_at   TEXT,
    duration_ms   INTEGER,
    stdout_path   TEXT,
    stdout_sha256 TEXT,
    stdout_bytes  INTEGER,
    stdout_lines  INTEGER,
    stderr_path   TEXT
);
CREATE INDEX IF NOT EXISTS ix_tool_runs_run ON tool_runs(run_id, step);

-- ---------------------------------------------------------------- ativos

CREATE TABLE IF NOT EXISTS entities (
    entity_key       TEXT PRIMARY KEY,            -- host:x.com | domain:x.com | ip:1.2.3.4 | service:1.2.3.4:443/tcp
    entity_type      TEXT NOT NULL,               -- host|domain|ip|service|endpoint
    label            TEXT NOT NULL,               -- forma legível (fqdn, ip, ...)
    root_domain      TEXT,
    first_seen_run   INTEGER NOT NULL REFERENCES runs(id),
    last_seen_run    INTEGER NOT NULL REFERENCES runs(id),
    first_seen_at    TEXT NOT NULL,
    last_seen_at     TEXT NOT NULL,
    exclusion_reason TEXT,                        -- out_of_scope|wildcard_dns|suppressed|NULL
    tags_json        TEXT
);
CREATE INDEX IF NOT EXISTS ix_entities_type  ON entities(entity_type);
CREATE INDEX IF NOT EXISTS ix_entities_root  ON entities(root_domain, entity_type);
CREATE INDEX IF NOT EXISTS ix_entities_seen  ON entities(last_seen_run);

-- ---------------------------------------------------------------- fatos por rodada

CREATE TABLE IF NOT EXISTS run_observations (
    run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    entity_key  TEXT    NOT NULL REFERENCES entities(entity_key),
    attribute   TEXT    NOT NULL,                 -- a|aaaa|cname|ns|mx|txt|soa|caa|source|flag|...
    value       TEXT    NOT NULL,
    tool_run_id INTEGER REFERENCES tool_runs(id),
    observed_at TEXT    NOT NULL,
    PRIMARY KEY (run_id, entity_key, attribute, value)
);
CREATE INDEX IF NOT EXISTS ix_obs_entity ON run_observations(entity_key, attribute);
CREATE INDEX IF NOT EXISTS ix_obs_attr   ON run_observations(run_id, attribute);

-- ---------------------------------------------------------------- histórico SCD2

CREATE TABLE IF NOT EXISTS attribute_history (
    id             INTEGER PRIMARY KEY,
    entity_key     TEXT    NOT NULL REFERENCES entities(entity_key),
    attribute      TEXT    NOT NULL,
    value          TEXT    NOT NULL,
    first_seen_run INTEGER NOT NULL,
    last_seen_run  INTEGER NOT NULL,
    first_seen_at  TEXT    NOT NULL,
    last_seen_at   TEXT    NOT NULL,
    valid_from_run INTEGER NOT NULL,              -- rodada em que passou a ser o valor vigente
    valid_to_run   INTEGER,                       -- rodada em que deixou de ser vigente (NULL = atual)
    times_seen     INTEGER NOT NULL DEFAULT 1,
    is_current     INTEGER NOT NULL DEFAULT 1
);
-- no máximo um valor vigente por (entidade, atributo)
CREATE UNIQUE INDEX IF NOT EXISTS ux_attr_current
    ON attribute_history(entity_key, attribute) WHERE is_current = 1;
CREATE INDEX IF NOT EXISTS ix_attr_span   ON attribute_history(valid_from_run, valid_to_run);
CREATE INDEX IF NOT EXISTS ix_attr_lookup ON attribute_history(entity_key, attribute, is_current);

-- ---------------------------------------------------------------- wildcard DNS

CREATE TABLE IF NOT EXISTS wildcard_zones (
    id                INTEGER PRIMARY KEY,
    domain            TEXT    NOT NULL,
    run_id            INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    ips_json          TEXT,
    cnames_json       TEXT,
    sample_labels_json TEXT,
    resolved_count    INTEGER NOT NULL DEFAULT 0,
    probed_count      INTEGER NOT NULL DEFAULT 0,
    detected_at       TEXT    NOT NULL,
    UNIQUE (domain, run_id)
);

-- ---------------------------------------------------------------- supressões/FP

CREATE TABLE IF NOT EXISTS suppressions (
    id         INTEGER PRIMARY KEY,
    pattern    TEXT NOT NULL,                     -- glob sobre label ou entity_key (fnmatch)
    attribute  TEXT,                              -- NULL = qualquer
    reason     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    created_by TEXT
);

-- ---------------------------------------------------------------- views útiles

-- entidades "limpas" (fora de exclusões conhecidas)
CREATE VIEW IF NOT EXISTS v_clean_entities AS
SELECT * FROM entities WHERE exclusion_reason IS NULL;

-- tudo que nasceu ou morreu em cada rodada (visão de auditoria)
CREATE VIEW IF NOT EXISTS v_attribute_changes AS
SELECT h.*,
       CASE WHEN h.valid_to_run IS NULL THEN 'vigente'
            WHEN h.valid_from_run = h.valid_to_run THEN 'transitorio'
            ELSE 'encerrado' END AS estado
FROM attribute_history h
WHERE h.valid_from_run IS NOT NULL;

-- resumo por rodada
CREATE VIEW IF NOT EXISTS v_run_summary AS
SELECT r.id                AS run_id,
       r.status            AS status,
       r.started_at        AS started_at,
       r.finished_at       AS finished_at,
       s.name              AS scope_name,
       s.authorization_ref AS authorization_ref,
       (SELECT COUNT(*) FROM entities e WHERE e.first_seen_run <= r.id AND e.last_seen_run >= r.id) AS entities_present,
       (SELECT COUNT(*) FROM entities e WHERE e.first_seen_run = r.id)  AS entities_new,
       (SELECT COUNT(*) FROM run_observations o WHERE o.run_id = r.id)  AS observations
FROM runs r JOIN scopes s ON s.id = r.scope_id;
