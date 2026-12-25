#!/usr/bin/env bash
# Pedidos del panel que necesitan al servidor (root), no al contenedor.
#
# Hoy hay uno: "Activar HTTPS" (Configuracion > Seguridad > HTTPS y
# certificado). El panel deja server/data/requests/https.request y una
# unidad .path de systemd corre este script en segundos: crea el
# certificado (scripts/tls_cert.sh), pone SERVER_TLS=true en el .env,
# recrea el contenedor del panel y pasa el agente de este equipo a
# https://. El resultado queda en server/data/requests/https.status, que
# el panel muestra. Los agentes de los demas servidores siguen llegando
# por http:// (el puerto 8000 atiende los dos) y se pasan a https:// solos
# con su actualizacion automatica.
#
# Del archivo del pedido solo importa que exista: no se lee su contenido.
# Asi el panel no puede pedirle al servidor nada mas que esto.
#
#   sudo bash scripts/panel_requests.sh             atiende los pedidos pendientes
#   sudo bash scripts/panel_requests.sh --install   instala la unidad .path (lo hacen
#                                                   install.sh y update.sh)
#   sudo bash scripts/panel_requests.sh --remove    la quita
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO" || exit 1
DIR="$REPO/server/data/requests"
UNIT=shinji-soc-requests
AGENT_DIR=/opt/shinji-soc-agent

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }

[ "$(id -u)" -eq 0 ] || { echo "Hay que correrlo como root (sudo)." >&2; exit 1; }

install_units() {
  command -v systemctl >/dev/null 2>&1 || { echo "Necesita systemd." >&2; return 1; }
  mkdir -p "$DIR"
  chmod 755 "$DIR"
  cat > "/etc/systemd/system/$UNIT.service" <<EOF
[Unit]
Description=Shinji SOC: pedidos del panel al servidor (activar HTTPS)
After=docker.service

[Service]
Type=oneshot
WorkingDirectory=$REPO
ExecStart=/usr/bin/env bash $REPO/scripts/panel_requests.sh
EOF
  cat > "/etc/systemd/system/$UNIT.path" <<EOF
[Unit]
Description=Shinji SOC: esperar pedidos del panel

[Path]
PathExistsGlob=$DIR/*.request

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now "$UNIT.path" >/dev/null 2>&1 || { echo "No se pudo activar $UNIT.path" >&2; return 1; }
  # El panel lo lee para saber si un pedido se atiende en segundos.
  date -u +%Y-%m-%dT%H:%M:%SZ > "$DIR/watcher"
  echo "Pedidos del panel: $UNIT.path activa (vigila $DIR)."
}

remove_units() {
  systemctl disable --now "$UNIT.path" 2>/dev/null || true
  rm -f "/etc/systemd/system/$UNIT.service" "/etc/systemd/system/$UNIT.path" "$DIR/watcher"
  systemctl daemon-reload 2>/dev/null || true
  echo "Pedidos del panel: unidad quitada."
}

status() {  # estado mensaje
  local msg=${2//\\/\/}
  msg=${msg//\"/\'}
  printf '{"state": "%s", "message": "%s", "at": "%s"}\n' "$1" "$msg" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$DIR/https.status.tmp"
  mv "$DIR/https.status.tmp" "$DIR/https.status"
  log "HTTPS: $1: $2"
}

env_tls() { grep -qiE '^[[:space:]]*SERVER_TLS[[:space:]]*=[[:space:]]*"?true' .env 2>/dev/null; }

set_tls() {  # true|false
  if grep -qE '^[[:space:]]*SERVER_TLS[[:space:]]*=' .env; then
    sed -i -E "s/^[[:space:]]*SERVER_TLS[[:space:]]*=.*/SERVER_TLS=$1/" .env
  else
    printf '\n# HTTPS del panel (Configuracion > Seguridad > HTTPS y certificado)\nSERVER_TLS=%s\n' "$1" >> .env
  fi
}

# El panel responde por HTTPS, desde dentro de su contenedor (sin verificar
# el certificado: es el contenedor hablando consigo mismo).
HTTPS_CHECK="import ssl, sys, urllib.request as u
try: u.urlopen('https://127.0.0.1:8000/login', timeout=5, context=ssl._create_unverified_context())
except Exception: sys.exit(1)"

wait_https() {
  local _
  for _ in $(seq 1 60); do
    docker compose exec -T server python -c "$HTTPS_CHECK" >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}

agent_value() { sed -n "s/^$1=//p" "$AGENT_DIR/.env" 2>/dev/null | tail -n 1 | tr -d '\r'; }

migrate_local_agent() {
  # El agente de este equipo (lo instala install.sh) llega al panel por
  # 127.0.0.1: se pasa a https:// con la CA de la instalacion.
  [ -f "$AGENT_DIR/.env" ] || return 0
  [ "$(agent_value SHINJI_SOC_SERVER_URL)" = "http://127.0.0.1:8000" ] || return 0
  install -m 644 -o root -g root certs/ca.crt "$AGENT_DIR/ca.crt" || return 1
  sed -i 's|^SHINJI_SOC_SERVER_URL=.*|SHINJI_SOC_SERVER_URL=https://127.0.0.1:8000|' "$AGENT_DIR/.env"
  if grep -q '^SHINJI_SOC_CA_FILE=' "$AGENT_DIR/.env"; then
    sed -i "s|^SHINJI_SOC_CA_FILE=.*|SHINJI_SOC_CA_FILE=$AGENT_DIR/ca.crt|" "$AGENT_DIR/.env"
  else
    echo "SHINJI_SOC_CA_FILE=$AGENT_DIR/ca.crt" >> "$AGENT_DIR/.env"
  fi
  systemctl restart shinji-soc-agent 2>/dev/null || true
  log "Agente de este equipo: ahora habla con https://127.0.0.1:8000"
}

enable_https() {
  local out
  status running "Creando el certificado"
  if ! out=$(bash scripts/tls_cert.sh 2>&1); then
    status error "No se pudo crear el certificado: $(printf '%s\n' "$out" | tail -n 1)"
    return 1
  fi
  if env_tls && wait_https; then
    migrate_local_agent
    status ok "HTTPS ya estaba activo"
    return 0
  fi
  set_tls true
  status running "Reiniciando el panel con HTTPS"
  docker compose up -d server >/dev/null 2>&1
  if ! wait_https; then
    # No dejar el panel caido: vuelve a HTTP como estaba.
    set_tls false
    docker compose up -d server >/dev/null 2>&1
    status error "El panel no respondio por HTTPS en 2 minutos; sigue por HTTP. Detalle: docker compose logs server"
    return 1
  fi
  migrate_local_agent
  status ok "HTTPS activo"
}

case "${1:-}" in
  --install) install_units; exit $? ;;
  --remove) remove_units; exit 0 ;;
  -h|--help) sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  "") ;;
  *) echo "Opcion desconocida: $1 (usa --help)" >&2; exit 2 ;;
esac

exec 9>/run/shinji-soc-requests.lock
flock -n 9 || { log "Ya se esta atendiendo un pedido."; exit 0; }

if [ -e "$DIR/https.request" ]; then
  # Se borra antes de empezar: la unidad .path no vuelve a dispararse por
  # el mismo pedido, y uno nuevo mientras tanto se atiende despues.
  rm -f "$DIR/https.request"
  enable_https
fi
exit 0
