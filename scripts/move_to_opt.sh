#!/usr/bin/env bash
# Mueve una instalacion del panel a /opt/shinji-soc, la carpeta estandar
# desde diciembre de 2026 (docs/INSTALACION.md, seccion 13).
#
#   sudo bash scripts/move_to_opt.sh            mueve la instalacion
#   sudo bash scripts/move_to_opt.sh --check    solo dice que haria
#
# Se corre desde la carpeta actual del panel (la del git clone). Que hace:
#   1. Pausa la actualizacion automatica y espera a que termine una en curso.
#   2. Detiene los contenedores (docker compose down, sin -v: los volumenes
#      con la base y el modelo de IA quedan intactos).
#   3. Mueve la carpeta completa (codigo, .env, respaldos, base GeoIP).
#   4. Conserva el nombre del proyecto de Compose, que sale del nombre de la
#      carpeta y del que salen los volumenes (la base): si la carpeta vieja
#      no se llamaba shinji-soc, lo fija en el .env (COMPOSE_PROJECT_NAME).
#      Despues levanta los contenedores desde /opt.
#   5. Si estaba la actualizacion automatica, la reinstala con la ruta nueva.
# Los agentes no cambian: hablan con el panel por su direccion, no por la
# carpeta.
set -euo pipefail

DEST=/opt/shinji-soc
UNIT=shinji-soc-update
HEALTH_TIMEOUT="${SHINJI_SOC_HEALTH_TIMEOUT:-180}"
# Comprobacion de que el panel responde, desde dentro de su contenedor:
# primero por HTTPS (SERVER_TLS=true) y si no por HTTP. Sin verificar el
# certificado: es el contenedor hablando consigo mismo.
PANEL_CHECK="import ssl, sys, urllib.request as u
c = ssl._create_unverified_context()
def ok(s):
    try: return u.urlopen(s + '://127.0.0.1:8000/login', timeout=5, context=c).status == 200
    except Exception: return False
sys.exit(0 if ok('https') or ok('http') else 1)"
SRC="$(cd "$(dirname "$0")/.." && pwd -P)"

CHECK_ONLY=0
case "${1:-}" in
  --check) CHECK_ONLY=1 ;;
  "") ;;
  -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
  *) echo "Opcion desconocida: $1 (usa --check o --help)" >&2; exit 2 ;;
esac

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }
fail() { log "ERROR: $*" >&2; exit 1; }

[ "$EUID" -eq 0 ] || fail "hay que correrlo como root (sudo)"
command -v docker >/dev/null 2>&1 || fail "falta docker"
if [ "$SRC" = "$DEST" ]; then
  log "El panel ya esta en $DEST: no hay nada que mover."
  exit 0
fi
[ -d "$SRC/.git" ] && [ -f "$SRC/docker-compose.yml" ] || fail "$SRC no es una instalacion del panel (falta .git o docker-compose.yml)"
[ -f "$SRC/.env" ] || fail "$SRC no tiene .env: no parece una instalacion en uso"
[ ! -e "$DEST" ] || fail "$DEST ya existe; muevelo o borralo antes (no se mezclan dos instalaciones)"
case "$DEST/" in "$SRC"/*) fail "$DEST esta dentro de $SRC" ;; esac

cd "$SRC"
compose_project() { docker compose config 2>/dev/null | sed -n '1s/^name: //p'; }
project=$(compose_project)
[ -n "$project" ] || fail "docker compose config fallo en $SRC; revisa el .env y docker-compose.yml"
timer=0
[ -f "/etc/systemd/system/$UNIT.timer" ] && timer=1

log "Origen:   $SRC"
log "Destino:  $DEST"
log "Proyecto de Compose: $project (volumenes ${project}_db_data y ${project}_ollama_data, no se tocan)"
[ "$timer" -eq 1 ] && log "Actualizacion automatica: instalada; se reinstala con la ruta nueva." \
  || log "Actualizacion automatica: no instalada."
if [ "$CHECK_ONLY" -eq 1 ]; then
  log "Solo revision (--check): no se cambio nada."
  exit 0
fi

# 1. Que el temporizador no actualice a mitad del cambio, y esperar a una
#    actualizacion en curso (usa el mismo candado que scripts/update.sh).
if [ "$timer" -eq 1 ]; then
  systemctl stop "$UNIT.timer" 2>/dev/null || true
fi
if command -v flock >/dev/null 2>&1; then
  exec 9>"/tmp/shinji-soc-update.lock"
  log "Esperando a que termine una actualizacion en curso, si la hay..."
  flock -w 900 9 || fail "una actualizacion sigue en curso despues de 15 minutos; reintenta despues"
fi

# 2 y 3. Detener, mover.
log "Deteniendo los contenedores (los volumenes se conservan)..."
docker compose down
mkdir -p "$(dirname "$DEST")"
log "Moviendo $SRC a $DEST..."
mv "$SRC" "$DEST"
cd "$DEST"

# 4. Mismo proyecto = mismos volumenes. Compose toma el nombre de la carpeta
#    ("Shinji-SOC" da shinji-soc, igual que /opt/shinji-soc); con otra
#    carpeta, sin esto, arrancaria con una base vacia. COMPOSE_PROJECT_NAME
#    en el .env gana sobre el nombre de la carpeta.
if [ "$(compose_project)" != "$project" ]; then
  log "La carpeta nueva daria otro proyecto de Compose: se fija $project en el .env (COMPOSE_PROJECT_NAME)."
  printf '\n# Proyecto de Compose de esta instalacion (sus volumenes son %s_*). Lo agrego scripts/move_to_opt.sh.\nCOMPOSE_PROJECT_NAME=%s\n' \
    "$project" "$project" >> .env
  [ "$(compose_project)" = "$project" ] || fail "el proyecto de Compose cambio de nombre en $DEST; NO se levanto nada. Agrega COMPOSE_PROJECT_NAME=$project al .env y corre: docker compose up -d"
fi
log "Levantando los contenedores desde $DEST..."
docker compose up -d

waited=0
until docker compose exec -T server python -c \
  "$PANEL_CHECK" \
  >/dev/null 2>&1; do
  [ "$waited" -ge "$HEALTH_TIMEOUT" ] && fail "el panel no respondio en ${HEALTH_TIMEOUT} s desde $DEST. Revisa: cd $DEST && docker compose logs server"
  sleep 5
  waited=$((waited + 5))
done
log "El panel responde desde $DEST."

# 5. Las unidades de systemd tienen la ruta escrita: se regeneran.
if [ "$timer" -eq 1 ]; then
  bash "$DEST/scripts/install_auto_update.sh"
fi

log "Listo. A partir de ahora los comandos se corren en $DEST (cd $DEST)."
