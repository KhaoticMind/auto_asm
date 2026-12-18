"""App web do analista: view **somente-leitura** do banco canônico.

Camada opcional (D87): o núcleo da ferramenta continua stdlib-only; o Flask
(venv local, `requirements-serve.txt`) é usado somente aqui. Sem o Flask,
`asm serve` explica como instalá-lo e o resto da ferramenta funciona igual.

Regras de desenho — espelham os invariantes do §4.4 do AGENTS.md:

* **Read-only de verdade**: o SQLite é aberto com ``mode=ro`` na URI — o
  driver recusa escrita, não uma convenção. `collect` é imutável; a UI nunca
  escreve no banco (e não dispara rodada).
* **Todo número reconferível por SQL** (invariante 10): a API roda as MESMAS
  queries do relatório (``certificate_summary``, distribuição por provedor,
  ``tool_runs_aggregated``). A tela é o relatório, navegável.
* **Nada de medição volátil** (invariante 15): expiração de certificado é
  derivada na hora a partir de ``tls_not_after``, nunca armazenada.
* **Dado sensível**: bind em 127.0.0.1 por default; expor fora do loopback é
  decisão explícita do operador (o comando avisa).
"""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from flask import Flask

    from asm.config import Config

__all__ = ["create_app", "open_readonly"]


def open_readonly(db_path: str | Path) -> sqlite3.Connection:
    """Conexão **somente-leitura** (o driver impede escrita; D87)."""
    uri = Path(db_path).expanduser().resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def create_app(cfg: "Config") -> "Flask":
    """Factory da aplicação Flask (importa o Flask aqui — camada opcional)."""
    import sqlite3 as _sqlite3

    from flask import Flask, g, send_from_directory

    from asm.webapp.api import api

    if not Path(cfg.db_path).exists():
        raise FileNotFoundError(
            f"banco não encontrado em {cfg.db_path}. Rode `python -m asm init` primeiro."
        )

    app = Flask(__name__, static_folder="static", static_url_path="/static")
    app.json.ensure_ascii = False
    app.config["ASM_CFG"] = cfg
    app.config["ASM_LOG"] = logging.getLogger("asm.webapp")
    app.register_blueprint(api)

    @app.teardown_appcontext
    def _fechar_conexao(_exc: BaseException | None) -> None:
        store = g.pop("asm_store", None)
        if store is not None:
            try:
                store.conn.close()
            except _sqlite3.Error:
                pass

    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    return app
