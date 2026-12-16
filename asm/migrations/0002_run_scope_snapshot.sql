-- 0002_run_scope_snapshot.sql
--
-- Auditoria: a autorização (ROE) e a definição do escopo passam a ser SNAPSHOTS por
-- rodada. Antes, `authorization_ref` vivia apenas em `scopes` (mutável): mudar a ROE
-- alteraria retroativamente o cabeçalho de relatórios antigos.
--
-- Sem snapshot, não há como provar sob qual autorização uma rodada foi executada.

ALTER TABLE runs ADD COLUMN authorization_ref TEXT;
ALTER TABLE runs ADD COLUMN scope_snapshot_json TEXT;
ALTER TABLE runs ADD COLUMN scope_hash TEXT;

DROP VIEW IF EXISTS v_run_summary;
CREATE VIEW v_run_summary AS
SELECT r.id                AS run_id,
       r.status            AS status,
       r.started_at        AS started_at,
       r.finished_at       AS finished_at,
       s.name              AS scope_name,
       COALESCE(r.authorization_ref, s.authorization_ref) AS authorization_ref,
       (SELECT COUNT(*) FROM entities e WHERE e.first_seen_run <= r.id AND e.last_seen_run >= r.id) AS entities_present,
       (SELECT COUNT(*) FROM entities e WHERE e.first_seen_run = r.id)  AS entities_new,
       (SELECT COUNT(*) FROM run_observations o WHERE o.run_id = r.id)  AS observations
FROM runs r JOIN scopes s ON s.id = r.scope_id;
