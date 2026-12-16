"""Executor de ferramentas externas com proveniência e guarda de escopo.

Toda execução de binário passa por aqui. O coletor NÃO chama `subprocess`: ele
declara alvos e argumentos; o `Runner` valida política/escopo, grava input,
executa, persiste a linha de proveniência em `tool_runs` e devolve o resultado.

Regra de ouro (defesa em profundidade): se qualquer alvo estiver fora do escopo, o
lote é NEGADO e nada é executado — mesmo que o coletor tenha errado o filtro.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import sqlite3
import queue
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator, Sequence

from .config import Config
from .db import utcnow
from .policy import check_targets, check_tool, tier_of
from .scope import Scope

_VERSION_RE = re.compile(r"v?\d+\.\d+(?:\.\d+)?")


def _iter_linhas(caminho: str) -> Iterator[str]:
    """Itera as linhas de um arquivo SEM carregá-lo inteiro na memória."""
    try:
        with open(caminho, encoding="utf-8", errors="replace") as fh:
            yield from fh
    except OSError:
        return


@dataclass
class ToolRunResult:
    """Resultado (e proveniência) de uma execução."""

    tool_run_id: int | None
    step: str
    tool: str
    tool_version: str | None
    tier: int
    argv: list[str]
    status: str  # ok|error|timeout|denied|planned
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    stdout_path: str | None = None
    stdout_sha256: str | None = None
    stdout_lines: int = 0
    stderr_path: str | None = None
    duration_ms: int = 0
    error: str | None = None
    input_count: int = 0
    input_sha256: str | None = None
    parse_errors: int = 0

    @property
    def ok(self) -> bool:
        return self.status in ("ok", "planned")

    def stdout_text(self) -> str:
        """Saída completa — do ARQUIVO quando não está em memória.

        O runner escreve a saída em disco em fluxo e não a mantém em RAM: ler de volta um
        crawl já custou **7,8 GB** para um arquivo de 869 MB (o `str` do Python usa 4
        bytes/caractere quando o conteúdo sai do plano básico). Quem PRECISA do texto
        inteiro (XML do nmap, whatweb) chama isto; quem itera linha a linha usa `json_lines`.
        """
        if self.stdout:
            return self.stdout
        if not self.stdout_path:
            return ""
        try:
            with open(self.stdout_path, encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    def tail_lines(self, n: int) -> str:
        """Últimas `n` linhas, lidas do arquivo SEM materializar o resto (O(n) de memória)."""
        if n <= 0:
            return ""
        if self.stdout:
            linhas = self.stdout.splitlines(keepends=True)
            return "".join(linhas[-n:]) if linhas else ""
        if not self.stdout_path:
            return ""
        from collections import deque

        try:
            with open(self.stdout_path, encoding="utf-8", errors="replace") as fh:
                return "".join(deque(fh, maxlen=n))
        except OSError:
            return ""

    def json_lines(self) -> Iterator[dict]:
        """Itera JSONL do stdout, tolerando linhas inválidas.

        Se o texto não está em memória, LÊ O ARQUIVO LINHA A LINHA (`splitlines()` do
        texto inteiro alocaria uma lista com todas as linhas — metade a mais do pico).
        """
        if self.stdout:
            fonte: Iterable[str] = self.stdout.splitlines()
        elif self.stdout_path:
            fonte = _iter_linhas(self.stdout_path)
        else:
            fonte = ()
        for line in fonte:
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                self.parse_errors += 1
                continue
            if isinstance(obj, dict):
                yield obj

    def argv_display(self) -> str:
        return " ".join(self.argv)


class ScopeViolation(Exception):
    """Tentativa de execução fora do escopo autorizado."""


class Runner:
    def __init__(
        self,
        conn: sqlite3.Connection,
        cfg: Config,
        scope: Scope,
        run_id: int,
        run_dir: Path,
        *,
        logger: logging.Logger | None = None,
        dry_run: bool = False,
    ) -> None:
        self.conn = conn
        self.cfg = cfg
        self.scope = scope
        self.run_id = run_id
        self.run_dir = Path(run_dir)
        self.log = logger or logging.getLogger("asm")
        self.dry_run = dry_run
        self._seq = 0
        self._versions: dict[str, str | None] = {}

    # ------------------------------------------------------------------ utilidades

    def tool_path(self, tool: str) -> str:
        path = self.cfg.tool(tool)
        if not path:
            raise FileNotFoundError(
                f"ferramenta '{tool}' não encontrada no PATH nem no config.json"
            )
        return path

    def version(self, tool: str) -> str | None:
        """Versão da ferramenta (cacheado). Alimenta a proveniência da rodada."""
        if tool in self._versions:
            return self._versions[tool]
        version: str | None = None
        path = self.cfg.tool(tool)
        if path:
            # `dig` (BIND) só aceita `-v` e responde "Invalid option" para `-version`; sem
            # isto a proveniência do `dnssec_walk` ficaria sem versão. Allowlist explícita
            # porque `-v` é "verbose" em outras ferramentas (não pode virar regra geral).
            flags = ["-version", "--version"] + (["-v"] if tool in {"dig"} else [])
            for flag in flags:
                try:
                    proc = subprocess.run(
                        [path, flag],
                        capture_output=True,
                        text=True,
                        timeout=self.cfg.version_timeout_s,
                        encoding="utf-8",
                        errors="replace",
                    )
                except (OSError, subprocess.SubprocessError):
                    break
                version = self._parse_version(f"{proc.stdout}\n{proc.stderr}")
                if version:
                    break
        self._versions[tool] = version
        return version

    @staticmethod
    def _parse_version(blob: str) -> str | None:
        """Extrai a versão de saídas heterogêneas (PD tools, nmap, masscan...)."""
        fallback: str | None = None
        for line in blob.splitlines():
            line = line.strip()
            low = line.lower()
            if not line or low.startswith(("usage", "example", "masscan -p")):
                continue
            match = _VERSION_RE.search(line)
            if not match:
                continue
            if "version" in low or "current" in low or line.startswith("v"):
                return match.group(0)
            fallback = fallback or match.group(0)
        return fallback

    def versions(self) -> dict[str, str | None]:
        return dict(self._versions)

    def write_input(self, step: str, values: Sequence[str]) -> tuple[Path, str, int]:
        """Materializa a lista de alvos em disco (reprodutibilidade)."""
        path = self.run_dir / f"{self._seq:02d}-{step}.in"
        payload = "\n".join(values) + ("\n" if values else "")
        path.write_text(payload, encoding="utf-8")
        digest = hashlib.sha256(payload.encode()).hexdigest()
        return path, digest, len(values)

    # ------------------------------------------------------------------ execução

    def run(
        self,
        *,
        step: str,
        tool: str,
        argv: Sequence[str],
        tier: int | None = None,
        targets: Sequence[str] | None = None,
        target_kind: str = "host",
        derived: bool = False,
        allow_targets: Sequence[str] | None = None,
        stdin_text: str | None = None,
        timeout_s: int | None = None,
        input_path: Path | None = None,
        input_sha256: str | None = None,
        input_count: int = 0,
        on_lines: "Callable[[list[str], int], None] | None" = None,
        cwd: str | None = None,
    ) -> ToolRunResult:
        self._seq += 1
        tier_val = tier_of(tool) if tier is None else int(tier)
        version = self.version(tool)
        result = ToolRunResult(
            tool_run_id=None,
            step=step,
            tool=tool,
            tool_version=version,
            tier=tier_val,
            argv=list(argv),
            status="ok",
            input_count=input_count,
            input_sha256=input_sha256,
        )

        # 1) política por ferramenta
        decision = check_tool(tool, self.scope, tier_val)
        if not decision.allowed:
            return self._persist(result, status="denied", error=decision.reason)

        # 2) política por alvo (só quando há alvos explícitos)
        if targets is not None:
            tdecision = check_targets(
                list(targets),
                self.scope,
                tier_val,
                kind=target_kind,
                derived=derived,
                allow=allow_targets or (),
            )
            if not tdecision.allowed:
                return self._persist(result, status="denied", error=tdecision.reason)

        # 3) dry-run: registra a intenção sem executar
        if self.dry_run:
            self.log.info("[dry-run] %s: %s", step, result.argv_display())
            return self._persist(result, status="planned")

        start = time.monotonic()
        orcamento = int(timeout_s or self.cfg.tool_timeout_s)
        # Evidência e proveniência desde o PRIMEIRO segundo: etapa morta aos 29 de 30 minutos
        # precisa deixar o que já coletou (arquivo + linha em `tool_runs`), não zero.
        out_path = self.run_dir / f"{self._seq:02d}-{step}-{tool}.jsonl"
        digest = hashlib.sha256()
        arquivo = out_path.open("w", encoding="utf-8")
        result.tool_run_id = self._start_row(result, out_path)

        # Saída é LIDA EM FLUXO (não capturada no fim): passo longo sem sinal na tela é
        # "cego" para quem opera — e uma rodada de 15 min parece travada. O heartbeat não
        # muda o dado (mesmo arquivo, mesmo sha256), só o torna observável enquanto roda.
        try:
            proc = subprocess.Popen(
                list(argv),
                stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=self._env(),
                cwd=cwd or str(self.run_dir),
            )
        except FileNotFoundError as exc:
            arquivo.close()          # não vazar o descritor do bruto (o arquivo fica vazio)
            return self._persist(result, status="error", error=f"executável: {exc}")
        except OSError as exc:
            arquivo.close()
            return self._persist(result, status="error", error=f"OSError: {exc}")

        erros: list[str] = []
        total_linhas = 0
        tamanho_lote = max(1, int(self.cfg.observe_batch_lines))
        # A thread de drenagem faz só I/O (arquivo + hash + fila). A observação acontece na
        # THREAD PRINCIPAL: a conexão SQLite pertence a ela (`sqlite3` recusa uso de outra
        # thread), e observar dentro da thread fazia toda gravação falhar — em silêncio, se
        # o `except` engolisse. Este é o motivo de a fila existir.
        fila: "queue.Queue[str | None]" = queue.Queue()

        def _drenar_saida(tubo) -> None:
            nonlocal total_linhas
            if tubo is None:
                return
            try:
                for linha in tubo:
                    arquivo.write(linha)
                    digest.update(linha.encode("utf-8", "replace"))
                    total_linhas += 1
                    if on_lines is not None:
                        fila.put(linha)
                    if total_linhas % 500 == 0:
                        arquivo.flush()
            finally:
                tubo.close()
                fila.put(None)   # sentinela: fim do fluxo

        def _drenar(tubo, destino: list[str]) -> None:
            # stderr também drenado em paralelo: pipe cheio trava o processo filho
            if tubo is None:
                return
            try:
                for linha in tubo:
                    destino.append(linha)
            finally:
                tubo.close()

        drenadores = [
            threading.Thread(target=_drenar_saida, args=(proc.stdout,), daemon=True),
            threading.Thread(target=_drenar, args=(proc.stderr, erros), daemon=True),
        ]
        for drenador in drenadores:
            drenador.start()
        if stdin_text is not None and proc.stdin is not None:
            try:
                proc.stdin.write(stdin_text)
            except (BrokenPipeError, OSError):
                pass
            finally:
                try:
                    proc.stdin.close()
                except (BrokenPipeError, OSError):
                    pass

        intervalo = max(0, int(self.cfg.progress_interval_s))
        proximo_aviso = start + max(5, intervalo)
        estourou = False
        pendurada = False
        idle_real = 0.0
        # WATCHDOG DE PROGRESSO: prazo absoluto (12 h) não protege contra etapa TRAVADA — o
        # whatweb ficou 4 threads presas em SYN-SENT para um IP que engole pacote
        # (um IP do escopo; 3 hosts afetados) e não abortou o connect, apesar de
        # `--open-timeout 15`. Sem saída nova por `step_idle_timeout_s`, a etapa está
        # pendurada, não medindo.
        sem_progresso = float(int(getattr(self.cfg, "step_idle_timeout_s", 0) or 0))
        lote: list[str] = []
        fim_do_fluxo = on_lines is None

        def _observar_lote() -> None:
            """Grava o lote acumulado (thread principal) e reinicia o lote."""
            if not lote or on_lines is None:
                return
            try:
                on_lines(list(lote), int(result.tool_run_id or 0))
            except Exception:  # nunca derruba a coleta por erro de observação
                self.log.exception("falha ao observar lote de %s", step)
            lote.clear()

        marcas: dict[str, float] = {"ultima": start}
        # O watchdog precisa enxergar a SAÍDA DO PROCESSO, não só a fila de observação:
        # etapa sem streaming (`on_lines=None` — nmap, nmap_sweep, wildcard, ptr_lookup)
        # tem a fila vazia para sempre e era morta aos `step_idle_timeout_s` mesmo
        # produzindo saída (medido na rodada 2: ptr_lookup do /16 morreu aos 1800 s
        # com output chegando até o tick de 1770 s). `total_linhas` é incrementado pelo
        # dreno a cada linha lida do pipe — é o progresso real do processo.
        linhas_vistas = 0

        def _consumir_fila() -> None:
            nonlocal fim_do_fluxo
            while True:
                try:
                    item = fila.get_nowait()
                except queue.Empty:
                    break
                if item is None:
                    fim_do_fluxo = True
                    continue
                lote.append(item)
                marcas["ultima"] = time.monotonic()
                if len(lote) >= tamanho_lote:
                    _observar_lote()

        while True:
            _consumir_fila()
            if fim_do_fluxo and lote:
                _observar_lote()
            try:
                proc.wait(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                agora = time.monotonic()
                if agora - start > orcamento:
                    estourou = True
                    proc.kill()
                    break
                if total_linhas != linhas_vistas:
                    linhas_vistas = total_linhas
                    marcas["ultima"] = agora
                if sem_progresso and agora - marcas["ultima"] > sem_progresso:
                    pendurada = True
                    idle_real = agora - marcas["ultima"]
                    proc.kill()
                    break
                if intervalo and agora >= proximo_aviso:
                    self.log.info(
                        "%s: %d linha(s) recebida(s) em %.0fs",
                        step,
                        total_linhas,
                        agora - start,
                    )
                    proximo_aviso = agora + intervalo
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        for drenador in drenadores:
            drenador.join(timeout=5)
        _consumir_fila()
        _observar_lote()
        arquivo.flush()
        arquivo.close()

        result.duration_ms = int((time.monotonic() - start) * 1000)
        # NÃO ler a saída de volta para a memória. O arquivo está em disco, os lotes já foram
        # observados durante a execução, e o que resta é a cauda (`_parcial` lê só ela).
        # Ler de volta custava **7,8 GB** de pico para um crawl de 869 MB — era o que
        # impedia rodar o serviço numa VM modesta. Quem precisa do texto usa `stdout_text()`.
        result.stderr = "".join(erros)
        result.stdout_path = str(out_path)
        result.stdout_sha256 = digest.hexdigest()
        result.stdout_lines = total_linhas
        result.stdout_bytes = out_path.stat().st_size
        if result.stderr:
            err_path = self.run_dir / f"{self._seq:02d}-{step}-{tool}.err"
            err_path.write_text(result.stderr, encoding="utf-8")
            result.stderr_path = str(err_path)

        if estourou:
            return self._finish_row(
                result, status="timeout", error=f"timeout após {orcamento}s"
            )
        if pendurada:
            return self._finish_row(
                result,
                status="stalled",
                error=(
                    f"etapa pendurada: sem saída nova por {int(idle_real)}s "
                    f"(limite {int(sem_progresso)}s; {result.stdout_lines} linha(s) preservada(s))"
                ),
            )
        result.exit_code = proc.returncode
        status = "ok" if proc.returncode == 0 else "error"
        error = None if proc.returncode == 0 else f"exit code {proc.returncode}"
        return self._finish_row(result, status=status, error=error)

    def _env(self) -> dict[str, str]:
        import os

        env = dict(os.environ)
        env.update({k: str(v) for k, v in (self.cfg.env or {}).items()})
        env.setdefault("NO_COLOR", "1")
        return env

    @staticmethod
    def _as_text(blob: bytes | str | None) -> str:
        if blob is None:
            return ""
        if isinstance(blob, bytes):
            return blob.decode("utf-8", errors="replace")
        return blob

    def _persist(self, result: ToolRunResult, *, status: str, error: str | None = None) -> ToolRunResult:
        """Grava output bruto em disco (evidência) + linha em `tool_runs`."""
        result.status = status
        result.error = error
        now = utcnow()
        if result.stdout or status in ("ok", "error", "timeout"):
            out_path = self.run_dir / f"{self._seq:02d}-{result.step}-{result.tool}.jsonl"
            payload = result.stdout
            out_path.write_text(payload, encoding="utf-8")
            result.stdout_path = str(out_path)
            result.stdout_sha256 = hashlib.sha256(payload.encode()).hexdigest()
            result.stdout_lines = payload.count("\n") + (1 if payload and not payload.endswith("\n") else 0)
        if result.stderr:
            err_path = self.run_dir / f"{self._seq:02d}-{result.step}-{result.tool}.err"
            err_path.write_text(result.stderr, encoding="utf-8")
            result.stderr_path = str(err_path)

        cur = self.conn.execute(
            "INSERT INTO tool_runs(run_id, step, tool, tool_version, argv_json, tier, "
            "input_count, input_sha256, exit_code, status, error, started_at, finished_at, "
            "duration_ms, stdout_path, stdout_sha256, stdout_bytes, stdout_lines, stderr_path) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                self.run_id,
                result.step,
                result.tool,
                result.tool_version,
                json.dumps(result.argv, ensure_ascii=False),
                result.tier,
                result.input_count,
                result.input_sha256,
                result.exit_code,
                result.status,
                result.error,
                now,
                now,
                result.duration_ms,
                result.stdout_path,
                result.stdout_sha256,
                len(result.stdout.encode("utf-8")) if result.stdout else 0,
                result.stdout_lines,
                result.stderr_path,
            ),
        )
        result.tool_run_id = int(cur.lastrowid)
        self.conn.commit()
        self._log_result(result, status, error)
        return result

    def _start_row(self, result: ToolRunResult, out_path: Path) -> int:
        """Cria a linha de proveniência ANTES de executar.

        Assim a etapa **existe** mesmo se morrer no meio (timeout, kill, queda de energia), e
        o que já foi escrito em disco tem dono. Antes, a linha só nascia no fim: etapa morta =
        nenhum registro de que rodou.
        """
        agora = utcnow()
        cur = self.conn.execute(
            "INSERT INTO tool_runs(run_id, step, tool, tool_version, argv_json, tier, "
            "input_count, input_sha256, exit_code, status, error, started_at, finished_at, "
            "duration_ms, stdout_path, stdout_sha256, stdout_bytes, stdout_lines, stderr_path) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                self.run_id,
                result.step,
                result.tool,
                result.tool_version,
                json.dumps(result.argv, ensure_ascii=False),
                result.tier,
                result.input_count,
                result.input_sha256,
                None,
                "running",
                None,
                agora,
                None,
                0,
                str(out_path),
                "",
                0,
                0,
                None,
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def _finish_row(self, result: ToolRunResult, *, status: str, error: str | None) -> ToolRunResult:
        """Fecha a linha com o resultado do que foi REALMENTE escrito (sha parcial inclusive)."""
        result.status = status
        result.error = error
        self.conn.execute(
            "UPDATE tool_runs SET status=?, error=?, exit_code=?, finished_at=?, duration_ms=?, "
            "stdout_sha256=?, stdout_bytes=?, stdout_lines=?, stderr_path=? WHERE id=?",
            (
                status,
                error,
                result.exit_code,
                utcnow(),
                result.duration_ms,
                result.stdout_sha256 or "",
                result.stdout_bytes,
                result.stdout_lines,
                result.stderr_path,
                result.tool_run_id,
            ),
        )
        self.conn.commit()
        self._log_result(result, status, error)
        return result

    def _log_result(self, result: ToolRunResult, status: str, error: str | None) -> None:
        level = self.log.warning if status in ("error", "timeout", "denied") else self.log.info
        level(
            "tool_run #%s %s/%s -> %s (%d ms, %d linhas)%s",
            result.tool_run_id,
            result.step,
            result.tool,
            status,
            result.duration_ms,
            result.stdout_lines,
            f" | {error}" if error else "",
        )
        return result

    # ------------------------------------------------------------------ diagnóstico

    def doctor(self, tools: Sequence[str]) -> list[tuple[str, str, str]]:
        """(tool, caminho, versão) para um relatório rápido de ambiente."""
        out = []
        for tool in tools:
            path = self.cfg.tool(tool)
            out.append((tool, path or "NÃO ENCONTRADO", self.version(tool) if path else "-"))
        return out


def which_summary(tools: Sequence[str]) -> dict[str, str | None]:
    return {t: shutil.which(t) for t in tools}
