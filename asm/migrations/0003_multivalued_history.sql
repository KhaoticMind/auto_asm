-- 0003_multivalued_history.sql
--
-- Correção de modelagem: a vigência (SCD2) é por (entidade, atributo, **valor**), não
-- por (entidade, atributo).
--
-- Motivo: muitos atributos são multivalorados — `a`, `aaaa`, `ns`, `mx`, `tech`,
-- `tls_san`, `source`. Com a chave antiga, o segundo valor observado na MESMA rodada
-- fechava o span do primeiro (`valid_from_run = valid_to_run`), então
-- `current_attributes()` e `asm show` mostravam só o último valor.
--
-- Com a chave nova, cada valor tem seu próprio span e quem encerra é `close_absent`
-- (valor não observado na rodada). A verdade por rodada continua em `run_observations`.
--
-- A história já gravada com a regra antiga está incompleta: reconstrua com
-- `python -m asm rebuild-history` (replay determinístico de `run_observations`).

DROP INDEX IF EXISTS ux_attr_current;

CREATE UNIQUE INDEX IF NOT EXISTS ux_attr_current_value
    ON attribute_history(entity_key, attribute, value) WHERE is_current = 1;

CREATE INDEX IF NOT EXISTS ix_attr_current_entity
    ON attribute_history(entity_key, attribute) WHERE is_current = 1;
