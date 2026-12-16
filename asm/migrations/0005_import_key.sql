-- 0005_import_key.sql
--
-- Rodada pode ser COLETADA em outro lugar (rede corporativa, onde o DNS e o egress são
-- confiáveis) e importada para o banco canônico daqui: `asm export` -> leva o arquivo ->
-- `asm import`. Esta coluna guarda a identidade do arquivo importado para que importar
-- duas vezes o mesmo pacote seja no-op (idempotente), e não uma rodada duplicada.

ALTER TABLE runs ADD COLUMN import_key TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS ux_runs_import_key ON runs(import_key)
    WHERE import_key IS NOT NULL;

ALTER TABLE runs ADD COLUMN source_host TEXT;
