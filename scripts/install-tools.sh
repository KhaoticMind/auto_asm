#!/usr/bin/env bash
# install-tools.sh — instala as ferramentas externas que o auto_asm usa.
#
# Idempotente: o que já existe é PULADO. Rodar de novo não quebra nada.
#
#   scripts/install-tools.sh                 # instala o que falta
#   scripts/install-tools.sh --check         # só relata (não instala nada)
#   scripts/install-tools.sh --offline DIR   # instala a partir de binários já baixados
#   scripts/install-tools.sh --no-sudo       # não usa sudo (assume pacotes já instalados)
#
# Por que este script existe: o ambiente-alvo é corporativo/isolado, onde `pip install`
# não funciona e o egress costuma ser por allowlist. Cada ferramenta tem um caminho de
# instalação online E um caminho offline (`--offline`), e o relatório final diz
# exatamente o que faltou — em vez de o operador descobrir no meio de uma rodada.
#
# O auto_asm em si NÃO tem dependência de terceiro (só biblioteca padrão do Python ≥ 3.10).

set -uo pipefail

# ------------------------------------------------------------------ estado

FALHOU=()
OK=()
OFFLINE=""
CHECK=0
USAR_SUDO=1

for arg in "$@"; do
  case "$arg" in
    --check) CHECK=1 ;;
    --no-sudo) USAR_SUDO=0 ;;
    --offline) ;;
    -h|--help)
      sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *)
      if [ "${anterior:-}" = "--offline" ]; then OFFLINE="$arg"; fi ;;
  esac
  anterior="$arg"
done
if [ "$CHECK" = "1" ]; then USAR_SUDO=0; fi

CORES=0
[ -t 1 ] && CORES=1
if [ "$CORES" = "1" ]; then
  B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'
else
  B=""; G=""; Y=""; R=""; N=""
fi
titulo() { printf '\n%s== %s%s\n' "$B" "$*" "$N"; }
tem()    { command -v "$1" >/dev/null 2>&1; }

# diretórios onde as ferramentas ficam (o auto_asm as encontra via PATH/config)
PD_DIR="${HOME}/.pdtm/go/bin"
LOCAL_DIR="${HOME}/.local/bin"
PATH_ORIGINAL="$PATH"
export PATH="$LOCAL_DIR:$PD_DIR:$PATH"

# ------------------------------------------------------------------ sistema

detecta_pm() {
  for pm in apt-get dnf yum pacman apk zypper brew; do
    if tem "$pm"; then echo "$pm"; return; fi
  done
  echo ""
}

SUDO=""
prepara_sudo() {
  if [ "$USAR_SUDO" = "1" ] && [ "$(id -u)" != "0" ] && tem sudo; then SUDO="sudo"; fi
}

instala_pacote() {
  # instala pacotes do sistema; nunca falha o script (só registra)
  local pm; pm="$(detecta_pm)"
  local pkgs=("$@")
  if [ -z "$pm" ]; then
    FALHOU+=("pacotes: ${pkgs[*]} (nenhum gerenciador de pacotes reconhecido)")
    return
  fi
  if [ "$CHECK" = "1" ]; then
    FALHOU+=("pacotes: ${pkgs[*]} (faltando — modo --check)")
    return
  fi
  printf '   instalando: %s (%s)\n' "${pkgs[*]}" "$pm"
  case "$pm" in
    apt-get) $SUDO apt-get update -qq >/dev/null 2>&1 || true
             $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}" >/dev/null 2>&1 ;;
    dnf|yum) $SUDO "$pm" install -y -q "${pkgs[@]}" >/dev/null 2>&1 ;;
    pacman)  $SUDO pacman -S --noconfirm --needed "${pkgs[@]}" >/dev/null 2>&1 ;;
    apk)     $SUDO apk add --no-cache "${pkgs[@]}" >/dev/null 2>&1 ;;
    zypper)  $SUDO zypper -n install "${pkgs[@]}" >/dev/null 2>&1 ;;
    brew)    brew install "${pkgs[@]}" >/dev/null 2>&1 ;;
  esac
}

# nome do pacote por distro (o mesmo `dig` vem em nomes diferentes)
pacote_para() {
  local ferramenta="$1" pm; pm="$(detecta_pm)"
  case "$ferramenta:$pm" in
    dig:apt-get) echo "dnsutils" ;;
    dig:dnf|dig:yum|dig:zypper) echo "bind-utils" ;;
    dig:pacman) echo "bind" ;;
    dig:apk) echo "bind-tools" ;;
    dig:brew) echo "bind" ;;
    whatweb:apt-get) echo "whatweb" ;;
    whatweb:*) echo "whatweb" ;;
    *) echo "$ferramenta" ;;
  esac
}

# ------------------------------------------------------------------ go / pdtm

VAI_INSTALAR_GO=0
garante_go() {
  if tem go; then OK+=("go $(go version | awk '{print $3}')"); return 0; fi
  if [ -n "$OFFLINE" ] && [ -x "$OFFLINE/go" ]; then
    mkdir -p "$LOCAL_DIR" && cp "$OFFLINE/go" "$LOCAL_DIR/go" && chmod +x "$LOCAL_DIR/go"
    export PATH="$LOCAL_DIR:$PATH"
    OK+=("go (offline)")
    return 0
  fi
  if [ "$CHECK" = "1" ]; then FALHOU+=("go (faltando — modo --check)"); return 1; fi
  VAI_INSTALAR_GO=1
  instala_pacote golang-go
  if tem go; then OK+=("go (pacote do sistema)"); return 0; fi
  # fallback: tarball oficial (útil quando o pacote da distro é antigo)
  local versao="1.23.4" arq="go${versao}.linux-amd64.tar.gz"
  printf '   baixando Go %s de go.dev\n' "$versao"
  mkdir -p "$HOME/.local/go"
  if curl -fsSL "https://go.dev/dl/${arq}" -o "/tmp/${arq}" 2>/dev/null; then
    tar -C "$HOME/.local" -xzf "/tmp/${arq}" 2>/dev/null && rm -f "/tmp/${arq}"
    export PATH="$HOME/.local/go/bin:$PATH"
    OK+=("go ${versao} (tarball)")
    return 0
  fi
  FALHOU+=("go (não instalado: pacote indisponível e download falhou)")
  return 1
}

go_install() {
  local modulo="$1" binario="$2"
  if tem "$binario"; then OK+=("$binario (já presente)"); return 0; fi
  if [ -n "$OFFLINE" ] && [ -x "$OFFLINE/$binario" ]; then
    mkdir -p "$LOCAL_DIR" && cp "$OFFLINE/$binario" "$LOCAL_DIR/$binario"
    chmod +x "$LOCAL_DIR/$binario"
    OK+=("$binario (offline)")
    return 0
  fi
  if [ "$CHECK" = "1" ]; then FALHOU+=("$binario (faltando — modo --check)"); return 1; fi
  if ! tem go; then FALHOU+=("$binario (sem Go para instalar)"); return 1; fi
  printf '   go install %s\n' "$modulo"
  if GOBIN="$LOCAL_DIR" go install "$modulo" >/dev/null 2>&1 && [ -x "$LOCAL_DIR/$binario" ]; then
    OK+=("$binario (go install)")
  else
    FALHOU+=("$binario (go install falhou — egress bloqueado?)")
  fi
}

pdtm_instalar() {
  local ferramenta="$1"
  if tem "$ferramenta"; then OK+=("$ferramenta (já presente)"); return 0; fi
  if [ -n "$OFFLINE" ] && [ -x "$OFFLINE/$ferramenta" ]; then
    mkdir -p "$PD_DIR" && cp "$OFFLINE/$ferramenta" "$PD_DIR/$ferramenta"
    chmod +x "$PD_DIR/$ferramenta" && export PATH="$PD_DIR:$PATH"
    OK+=("$ferramenta (offline)")
    return 0
  fi
  if [ "$CHECK" = "1" ]; then FALHOU+=("$ferramenta (faltando — modo --check)"); return 1; fi
  if ! tem pdtm; then FALHOU+=("$ferramenta (sem pdtm para instalar)"); return 1; fi
  if pdtm -i "$ferramenta" -silent -duc >/dev/null 2>&1 && [ -x "$PD_DIR/$ferramenta" ]; then
    export PATH="$PD_DIR:$PATH"
    OK+=("$ferramenta (pdtm)")
  else
    FALHOU+=("$ferramenta (pdtm -i falhou — egress bloqueado?)")
  fi
}

# ------------------------------------------------------------------ nucleos

garante_templates() {
  # O modo `nuclei_mode=produto` casa o produto medido com workflows instalados; sem
  # templates o passo não mede NADA (e registra isso, mas é melhor ter).
  local destino="${HOME}/nuclei-templates"
  if [ -n "$OFFLINE" ] && [ -e "$OFFLINE/nuclei-templates" ]; then
    mkdir -p "$destino"
    cp -R "$OFFLINE/nuclei-templates/." "$destino/" 2>/dev/null && OK+=("nuclei-templates (offline)")
    return 0
  fi
  if [ -d "$destino/workflows" ] && [ "$(ls -1 "$destino/workflows" 2>/dev/null | wc -l)" -gt 10 ]; then
    OK+=("nuclei-templates ($(ls -1 "$destino/workflows" | wc -l) workflows)")
    return 0
  fi
  if [ "$CHECK" = "1" ]; then FALHOU+=("nuclei-templates (faltando — modo --check)"); return 1; fi
  if tem nuclei; then
    printf '   nuclei -update-templates\n'
    nuclei -update-templates -duc >/dev/null 2>&1 \
      && OK+=("nuclei-templates (baixados)") \
      || FALHOU+=("nuclei-templates (download falhou — egress bloqueado?)")
  else
    FALHOU+=("nuclei-templates (sem nuclei instalado)")
  fi
}

# ------------------------------------------------------------------ execução

titulo "auto_asm — instalação das ferramentas externas"
echo "  sistema: $(uname -srm)"
if grep -qi microsoft /proc/version 2>/dev/null; then
  echo "  detectado: WSL (Windows) — é Linux, então tudo funciona; o NAT do WSL2"
  echo "             afeta o tier 2 (ver AGENTS.md §6.23). Para medir de fora,"
  echo "             prefira um VPS Linux."
elif [ "$(uname -s)" = "Darwin" ]; then
  echo "  detectado: macOS (Homebrew)"
fi
echo "  pacotes: $(detecta_pm || echo 'nenhum reconhecido')"
[ -n "$OFFLINE" ] && echo "  modo: OFFLINE a partir de $OFFLINE"
[ "$CHECK" = "1" ] && echo "  modo: apenas verificacao (nada sera instalado)"

titulo "1/5 — Python (o auto_asm só usa biblioteca padrão)"
if tem python3; then
  VPY="$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null)"
  if python3 -c 'import sys;raise SystemExit(0 if sys.version_info>=(3,10) else 1)' 2>/dev/null; then
    OK+=("python3 ${VPY}")
  else
    FALHOU+=("python3 ${VPY} (o projeto exige >= 3.10)")
  fi
else
  instala_pacote python3
  tem python3 && OK+=("python3 (instalado)") || FALHOU+=("python3 (ausente)")
fi

titulo "2/5 — utilitários do sistema"
for f in git curl; do
  if tem "$f"; then OK+=("$f"); continue; fi
  [ "$CHECK" = "1" ] && { FALHOU+=("$f (faltando — modo --check)"); continue; }
  instala_pacote "$f"
  tem "$f" && OK+=("$f (instalado)") || FALHOU+=("$f (falhou)")
done

titulo "3/5 — ferramentas do sistema usadas nas medições"
prepara_sudo
# nmap: varredura por bloco + serviço/versão (tier 2)
if tem nmap; then OK+=("nmap $(nmap --version 2>/dev/null | head -1 | awk '{print $3}')")
else
  [ "$CHECK" = "1" ] && FALHOU+=("nmap (faltando — modo --check)") \
    || { instala_pacote "$(pacote_para nmap)"; tem nmap && OK+=("nmap (instalado)") || FALHOU+=("nmap (falhou)"); }
fi
# dig: DNS/DNSSEC (tier 1) — vem em dnsutils/bind-utils/bind-tools
if tem dig; then OK+=("dig $(dig -v 2>&1 | head -1 | awk '{print $2}')")
else
  [ "$CHECK" = "1" ] && FALHOU+=("dig (faltando — modo --check)") \
    || { instala_pacote "$(pacote_para dig)"; tem dig && OK+=("dig (instalado)") || FALHOU+=("dig (falhou)"); }
fi
# whatweb: segundo motor de fingerprint (tier 1) — ruby
if tem whatweb; then OK+=("whatweb")
else
  if [ "$CHECK" = "1" ]; then FALHOU+=("whatweb (faltando — modo --check)")
  else instala_pacote "$(pacote_para whatweb)"; tem whatweb && OK+=("whatweb (instalado)") || FALHOU+=("whatweb (falhou)"); fi
fi

titulo "4/5 — ferramentas do ProjectDiscovery (via pdtm)"
prepara_sudo
if garante_go; then
  go_install "github.com/projectdiscovery/pdtm/cmd/pdtm@latest" pdtm
fi
# ordem = ordem em que o projeto usa; todas as versões ficam registradas na proveniência
for f in subfinder dnsx httpx tlsx katana nuclei; do
  pdtm_instalar "$f"
done
# gau (tier 0, URLs históricas) NÃO é ProjectDiscovery: vem por go install
go_install "github.com/lc/gau/v2/cmd/gau@latest" gau
# opcional: screenshot (coletor ainda não escrito) — não falha o script
if [ -n "$OFFLINE" ] || [ "$CHECK" = "0" ]; then
  go_install "github.com/sensepost/gowitness@latest" gowitness || true
fi

titulo "5/5 — templates do nuclei (workflows do modo produto)"
garante_templates

# ------------------------------------------------------------------ PATH

titulo "PATH"
FALTA_PATH=()
for d in "$PD_DIR" "$LOCAL_DIR"; do
  case ":$PATH_ORIGINAL:" in
    *":$d:"*) ;;
    *) FALTA_PATH+=("$d") ;;
  esac
done
if [ "${#FALTA_PATH[@]}" -gt 0 ]; then
  echo "  Adicione ao seu shell (~/.bashrc ou ~/.zshrc) e reabra o terminal:"
  echo "    export PATH=\"${FALTA_PATH[*]// /:}:\$PATH\""
  echo "  (sem isso o auto_asm não encontra as ferramentas; ele também aceita"
  echo "   caminho explícito em config.json → tools.<nome>)"
else
  echo "  ok — os diretórios das ferramentas já estão no PATH"
fi

# ------------------------------------------------------------------ relatório

titulo "RELATÓRIO"
if [ "${#OK[@]}" -gt 0 ]; then
  echo "${G}presentes:${N}"
  printf '  %s\n' "${OK[@]}" | sort -u
fi
if [ "${#FALHOU[@]}" -gt 0 ]; then
  echo "${R}faltando / com problema:${N}"
  printf '  %s\n' "${FALHOU[@]}" | sort -u
fi

titulo "verificação pelo próprio projeto"
if tem python3; then
  # não falha o script: o `asm tools` é informativo
  python3 -m asm tools 2>&1 | tail -20 || true
fi

if [ "${#FALHOU[@]}" -gt 0 ]; then
  printf '\n%s%s%s\n' "$Y" \
    "Há itens faltando. Em ambiente isolado, use --offline DIR com os binários baixados" \
    "noutra máquina (subfinder, dnsx, httpx, tlsx, katana, nuclei, gau, dig, nmap, whatweb)."
  exit 1
fi
printf '\n%sTudo pronto.%s Rode `python -m asm tools` para confirmar as versões.\n' "$G" "$N"
