-- 0004_fact_vs_derivation.sql
--
-- Separa **fato coletado** de **derivação recomputável**.
--
-- Por quê: com a vigência por (entidade, atributo, valor) (migração 0003), re-rodar uma
-- derivação com regras melhores ACUMULA valores em vez de substituir — o host ficaria
-- "Windows" (regra v1) e "Windows Server 2019" (regra v2) vigentes ao mesmo tempo, e o
-- relatório mostraria contradição. Também valia para provedor/ASN.
--
-- Regra mecânica (exata, verificável): observação sem `tool_run_id` NÃO veio de nenhuma
-- ferramenta — foi calculada por normalize/classify/annotate/health. Logo:
--     tool_run_id IS NULL  -> origin = 'derive'
--     tool_run_id NOT NULL -> origin = 'collect'
--
-- Invariante: `collect` é append-only e imutável; `derive` pode ser substituído por
-- (rodada, derivation) — é recálculo, não histórico. A verdade continua em `collect`.

ALTER TABLE run_observations ADD COLUMN origin TEXT NOT NULL DEFAULT 'derive';
ALTER TABLE run_observations ADD COLUMN derivation TEXT;

UPDATE run_observations
   SET origin = CASE WHEN tool_run_id IS NULL THEN 'derive' ELSE 'collect' END;

-- derivações já existentes ganham nome e versão (para poderem ser substituídas)
UPDATE run_observations
   SET derivation = 'provider@v1'
 WHERE origin = 'derive'
   AND attribute IN ('provider', 'provider_method', 'provider_detail', 'provider_all',
                     'asn', 'asn_org', 'asn_country');

-- `derivation` nomeia apenas derivações **recomputáveis** (as que `asm annotate` sabe
-- refazer). O que o próprio pipeline calcula durante a coleta (flags de normalize,
-- exclusões, saúde) fica com origin='derive' e derivation NULL: não há como recomputar
-- isoladamente, então o rótulo seria mentira de auditabilidade.

CREATE INDEX IF NOT EXISTS ix_obs_derivation ON run_observations(run_id, derivation);
CREATE INDEX IF NOT EXISTS ix_obs_origin ON run_observations(run_id, origin);

-- Histórico de vigência: carrega a origem do fato que o criou. Valores aqui são sempre
-- DERIVADOS (o span é cálculo), mas guardar a origem permite auditoria e limpeza seletiva.
-- `asm rebuild-history` propaga estes dois campos a partir das observações.
ALTER TABLE attribute_history ADD COLUMN origin TEXT NOT NULL DEFAULT 'derive';
ALTER TABLE attribute_history ADD COLUMN derivation TEXT;

CREATE INDEX IF NOT EXISTS ix_attr_derivation ON attribute_history(derivation);

-- Conveniência: visão só dos fatos coletados das ferramentas (o que é imutável)
DROP VIEW IF EXISTS v_collected_observations;
CREATE VIEW v_collected_observations AS
SELECT * FROM run_observations WHERE origin = 'collect';

-- Conveniência: derivações por rodada (o que pode ser recalculado)
DROP VIEW IF EXISTS v_derived_observations;
CREATE VIEW v_derived_observations AS
SELECT * FROM run_observations WHERE origin = 'derive';
