#!/usr/bin/env bash
# Instala el panel de Shinji SOC en este equipo, de punta a punta:
#   1. instala lo que falte (git, Docker Engine, Docker Compose v2) y quita
#      lo que choca con Docker (podman-docker, docker.io, Compose v1...);
#   2. comprueba el resultado con scripts/check_requirements.sh;
#   3. crea el .env: pregunta la contrasena de la base de datos y genera la
#      clave de las sesiones (lo demas se cambia despues en Configuracion);
#   4. crea el certificado HTTPS del panel (una CA propia de esta
#      instalacion; scripts/tls_cert.sh): el panel queda en https://IP:8000;
#   5. levanta los contenedores, descarga el modelo de IA y, si quieres,
#      activa la actualizacion automatica;
#   6. instala el agente en este mismo equipo, para que el panel vigile
#      tambien el servidor donde corre;
#   7. muestra la direccion del panel y el codigo para crear la cuenta admin.
#
#   sudo bash scripts/install.sh              desde /opt/shinji-soc ya clonado
#   sudo bash install.sh                      suelto: clona en /opt/shinji-soc
#
# Opciones:
#   --yes        no pregunta: contrasena de la base al azar, actualizacion
#                automatica activada. Nunca borra datos sin preguntar: si
#                haria falta, se detiene.
#   --no-model   no descarga el modelo de IA (por ejemplo, si vas a usar
#                Claude); se baja despues con
#                docker compose exec ollama ollama pull qwen2.5:3b
#   --no-agent   no instala el agente en este equipo (el panel no se
#                vigila a si mismo)
#
# Se puede volver a correr: lo que ya esta hecho lo salta, y un .env que ya
# existe no se toca.
set -euo pipefail

DEST=/opt/shinji-soc
REPO_URL=https://github.com/Andy1218100/Shinji-SOC.git
CONFLICTS="docker.io docker-compose docker-compose-v2 docker-doc docker-buildx podman-docker containerd runc"
DOCKER_PKGS="docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin"
GUIDE="docs/INSTALACION.md"
# Comprobacion de que el panel responde, desde dentro de su contenedor:
# primero por HTTPS (SERVER_TLS=true) y si no por HTTP. Sin verificar el
# certificado: es el contenedor hablando consigo mismo.
PANEL_CHECK="import ssl, sys, urllib.request as u
c = ssl._create_unverified_context()
def ok(s):
    try: return u.urlopen(s + '://127.0.0.1:8000/login', timeout=5, context=c).status == 200
    except Exception: return False
sys.exit(0 if ok('https') or ok('http') else 1)"

ASSUME_YES=0
PULL_MODEL=1
INSTALL_AGENT=1
AGENT_DIR=/opt/shinji-soc-agent
for arg in "$@"; do
  case "$arg" in
    --yes) ASSUME_YES=1 ;;
    --no-model) PULL_MODEL=0 ;;
    --no-agent) INSTALL_AGENT=0 ;;
    -h|--help) sed -n '2,32p' "${BASH_SOURCE[0]:-$0}" 2>/dev/null || true; exit 0 ;;
    *) echo "Opcion desconocida: $arg (usa --help)" >&2; exit 2 ;;
  esac
done

step() { echo; echo "==> $*"; }
info() { echo "    $*"; }
die()  { echo; echo "ERROR: $*" >&2; exit 1; }

# Preguntas: siempre a la terminal, aunque el script llegue por una tuberia.
TTY=/dev/tty
if [ "$ASSUME_YES" -eq 0 ] && ! { : <"$TTY"; } 2>/dev/null; then
  die "no hay una terminal para hacer las preguntas: corre el instalador desde una sesion interactiva, o con --yes"
fi
# confirm "pregunta" S|N  -> 0 si la respuesta es si. Con --yes, la por defecto.
confirm() {
  local default=$2 answer hint="[s/N]"
  [ "$default" = S ] && hint="[S/n]"
  if [ "$ASSUME_YES" -eq 1 ]; then
    [ "$default" = S ]
    return
  fi
  read -r -p "    $1 $hint " answer <"$TTY" || answer=""
  answer=${answer:-$default}
  case "$answer" in s|S|si|SI|Si|y|Y) return 0 ;; *) return 1 ;; esac
}

[ "$EUID" -eq 0 ] || die "hay que correrlo como root: sudo bash $0"

# ---------------------------------------------------------------- sistema
. /etc/os-release 2>/dev/null || die "no se encuentra /etc/os-release: sistema no soportado"
case "${ID:-}:${VERSION_ID:-}" in
  ubuntu:22.04|ubuntu:24.04|ubuntu:26.04|ubuntu:26.10|debian:12|debian:13) ;;
  *) die "${PRETTY_NAME:-este sistema} no esta soportado: el instalador sirve para Ubuntu 22.04, 24.04, 26.04 y 26.10, y Debian 12 y 13 (los que soporta Docker Engine)" ;;
esac
if command -v pveversion >/dev/null 2>&1; then
  echo "Esto es un host de Proxmox VE. El panel va en una VM, no en el host ($GUIDE, seccion 2)."
  confirm "Instalar igual en el host?" N || exit 1
fi
[ -d /run/systemd/system ] || die "este equipo no arranco con systemd: Docker y la actualizacion automatica lo necesitan"

export DEBIAN_FRONTEND=noninteractive
APT_UPDATED=0
apt_update() { [ "$APT_UPDATED" -eq 1 ] || { apt-get update -q; APT_UPDATED=1; }; }
pkg_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"; }

# ---------------------------------------------------------------- codigo
# Corrido suelto (descargado o por una tuberia), clona el repositorio en
# /opt/shinji-soc y sigue con el instalador de ahi.
SELF=${BASH_SOURCE[0]:-}
REPO=""
if [ -n "$SELF" ] && [ -f "$(dirname "$SELF")/../docker-compose.yml" ]; then
  REPO=$(cd "$(dirname "$SELF")/.." && pwd)
fi
if [ -z "$REPO" ]; then
  step "Codigo de Shinji SOC en $DEST"
  if ! command -v git >/dev/null 2>&1; then
    apt_update; apt-get install -y -q git ca-certificates
  fi
  if [ -d "$DEST/.git" ]; then
    info "ya esta clonado"
  elif [ -e "$DEST" ]; then
    die "$DEST ya existe y no es una copia de Shinji SOC: muevela o borrala y vuelve a correr el instalador"
  else
    git clone -q "$REPO_URL" "$DEST"
  fi
  exec bash "$DEST/scripts/install.sh" "$@"
fi
cd "$REPO"
if [ "$REPO" != "$DEST" ]; then
  info "Aviso: el panel queda en $REPO. La guia lo instala en $DEST (scripts/move_to_opt.sh lo mueve)."
fi

# ---------------------------------------------------------------- requisitos
step "Paquetes basicos"
need=""
for p in git ca-certificates curl openssl iproute2; do pkg_installed "$p" || need="$need $p"; done
if [ -n "$need" ]; then
  apt_update; apt-get install -y -q $need
  info "instalado:$need"
else
  info "ya estaban: git, ca-certificates, curl, openssl, iproute2"
fi

# Docker Engine de verdad: el servicio responde, no es Podman y Compose es v2.
docker_engine_ok() {
  command -v docker >/dev/null 2>&1 || return 1
  docker --version 2>&1 | grep -qi podman && return 1
  local server major compose
  server=$(docker info --format '{{.ServerVersion}}' 2>/dev/null | head -n1)
  major=${server%%.*}
  case "$major" in ''|*[!0-9]*) return 1 ;; esac
  [ "$major" -ge 20 ] || return 1
  docker version 2>/dev/null | grep -qi podman && return 1
  compose=$(docker compose version --short 2>/dev/null | head -n1)
  compose=${compose#v}
  case "$compose" in [2-9].*|[1-9][0-9].*) return 0 ;; *) return 1 ;; esac
}

step "Paquetes que chocan con Docker Engine"
installed_conflicts=""
for p in $CONFLICTS; do pkg_installed "$p" && installed_conflicts="$installed_conflicts $p"; done
if [ -z "$installed_conflicts" ]; then
  info "ninguno"
else
  # apt quita tambien lo que depende de ellos (por ejemplo podman): se
  # muestra la lista completa antes de hacerlo.
  removes=$(apt-get -s remove $installed_conflicts 2>/dev/null | awk '/^Remv /{print $2}' | sort -u | paste -sd' ' - || true)
  echo "    Se van a quitar: ${removes:-$installed_conflicts}"
  info "(la lista de las guias de Docker; podman-docker hace que el comando docker sea Podman, y docker-compose es la v1, que no arranca con Python 3.12)"
  confirm "Quitarlos?" S || die "sin quitarlos, Docker Engine no se puede instalar bien ($GUIDE, seccion 2)"
  apt-get remove -y -q $installed_conflicts
  hash -r
  # podman-docker y docker-ce-cli traen los dos /usr/bin/docker: al quitar
  # el de Podman puede quedar Docker Engine sin su comando.
  if pkg_installed docker-ce-cli && ! command -v docker >/dev/null 2>&1; then
    apt-get install -y -q --reinstall docker-ce-cli
    hash -r
  fi
fi

# Podman que queda instalado: que no atienda el socket de Docker.
if command -v podman >/dev/null 2>&1; then
  step "Podman"
  if systemctl is-enabled --quiet podman.socket 2>/dev/null || systemctl is-active --quiet podman.socket 2>/dev/null \
     || systemctl is-active --quiet podman.service 2>/dev/null; then
    systemctl disable --now podman.socket podman.service >/dev/null 2>&1 || true
    info "apagado el servicio de Podman (podman.socket): ocupaba el lugar del socket de Docker"
  else
    info "instalado, sin servicio activo: no molesta"
  fi
  panel=$(podman ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^(shinji-soc|shinjisoc|proxsecure|prox-secure)[-_]' || true)
  if [ -n "$panel" ]; then
    echo "    Contenedores de Podman de un intento anterior del panel (retienen sus puertos):"
    printf '      %s\n' $panel
    if confirm "Borrarlos? (solo estos; los demas de Podman no se tocan)" S; then
      podman rm -f $panel >/dev/null
      info "borrados"
    else
      info "quedan: si ocupan los puertos 5432, 11434 u 8000, la comprobacion de abajo lo va a decir"
    fi
  fi
fi
if [ -L /run/docker.sock ]; then
  info "/run/docker.sock era un enlace a $(readlink /run/docker.sock): se borra para que lo cree Docker"
  rm -f /run/docker.sock
  systemctl restart docker.socket docker >/dev/null 2>&1 || true
fi

step "Docker Engine y Docker Compose v2"
if docker_engine_ok; then
  info "ya estaban: Docker $(docker info --format '{{.ServerVersion}}'), Compose $(docker compose version --short)"
else
  if ! pkg_installed docker-ce || ! pkg_installed docker-compose-plugin; then
    # Repositorio oficial de Docker, como en sus guias para Ubuntu y Debian.
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/$ID
Suites: ${UBUNTU_CODENAME:-$VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
    APT_UPDATED=0; apt_update
    apt-get install -y -q $DOCKER_PKGS
  fi
  systemctl enable --now docker >/dev/null 2>&1 || true
  systemctl restart docker
  docker_engine_ok || die "Docker Engine no responde despues de instalarlo: revisa 'systemctl status docker' y 'docker info'"
  info "Docker $(docker info --format '{{.ServerVersion}}'), Compose $(docker compose version --short)"
fi

step "Comprobacion de requisitos (scripts/check_requirements.sh)"
if ! SHINJI_SOC_INSTALLER=1 bash scripts/check_requirements.sh; then
  die "falta algo que el instalador no resuelve solo (por ejemplo un puerto ocupado por otro programa): resuelvelo con lo que indica cada [FALTA] y vuelve a correr el instalador"
fi

# ---------------------------------------------------------------- .env
env_get() { sed -n "s/^$1=//p" .env | tail -n1; }
env_set() {
  # Sin sed: la contrasena podria tener caracteres que sed interpreta.
  local key=$1 value=$2 tmp
  tmp=$(mktemp .env.XXXXXX)
  awk -v k="$key" -v v="$value" 'BEGIN { done = 0 }
    index($0, k "=") == 1 && !done { print k "=" v; done = 1; next }
    { print }
    END { if (!done) print k "=" v }' .env > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" .env
}

# Caracteres que Docker Compose o el .env interpretan: $ (variables),
# comillas, barra invertida, # (comentario), espacios.
valid_password() {
  local p=$1
  [ "${#p}" -ge 12 ] || { info "tiene que tener al menos 12 caracteres"; return 1; }
  case "$p" in
    *'$'*|*'"'*|*"'"*|*'\'*|*'`'*|*'#'*|*' '*)
      info "no puede tener \$, comillas, \\, \`, # ni espacios (Docker Compose los interpreta)"; return 1 ;;
  esac
  return 0
}

ask_db_password() {
  local p1 p2
  if [ "$ASSUME_YES" -eq 1 ]; then
    DB_PASSWORD=$(openssl rand -hex 24)
    info "contrasena de la base: generada al azar (queda en el .env)"
    return
  fi
  echo "    Contrasena para la base de datos. Postgres la guarda al crear la base: eligela ahora."
  echo "    Enter sin escribir nada = una al azar (queda en el .env; no hace falta recordarla)."
  while true; do
    read -r -s -p "    Contrasena: " p1 <"$TTY" || p1=""; echo
    if [ -z "$p1" ]; then
      DB_PASSWORD=$(openssl rand -hex 24)
      info "generada al azar"
      return
    fi
    valid_password "$p1" || continue
    read -r -s -p "    Repitela:   " p2 <"$TTY" || p2=""; echo
    [ "$p1" = "$p2" ] || { info "no coinciden, otra vez"; continue; }
    DB_PASSWORD=$p1
    return
  done
}

step "Configuracion (.env)"
if [ -f .env ]; then
  info ".env ya existe: no se cambia lo que tiene"
else
  cp .env.example .env
fi
# Tiene contrasenas: solo root. Y el panel corre sin capacidades de Linux
# (cap_drop: ALL): su root no podria escribir un .env, respaldos o datos de
# otro dueno (un repo clonado por otro usuario).
for path in .env backups server/data; do
  if [ -e "$path" ] && [ -n "$(find "$path" ! -user 0 -print -quit 2>/dev/null)" ]; then
    chown -R root:root "$path"
  fi
done
chmod 600 .env
project=$(docker compose config 2>/dev/null | sed -n '1s/^name: //p' || true)
[ -n "$project" ] || die "docker compose no lee docker-compose.yml en $REPO (prueba: docker compose config)"
db_volume="${project}_db_data"
pw=$(env_get POSTGRES_PASSWORD)
if [ -z "$pw" ] || [ "$pw" = change-me ]; then
  if docker volume inspect "$db_volume" >/dev/null 2>&1; then
    # La base ya existe (un intento anterior) con la contrasena de entonces:
    # una nueva no le serviria.
    echo "    Ya hay una base de datos de un intento anterior (volumen $db_volume)."
    echo "    Tiene la contrasena de entonces: una nueva no entraria."
    if [ "$ASSUME_YES" -eq 0 ] && confirm "Borrar esa base y empezar de cero? Se pierde lo que tenga" N; then
      docker compose down >/dev/null 2>&1 || true
      docker volume rm "$db_volume" >/dev/null
      info "base anterior borrada"
    else
      again="vuelve a correr el instalador"
      [ "$ASSUME_YES" -eq 1 ] && again="$again (sin --yes, para que pregunte si borrarla)"
      die "la base anterior quedo como estaba. Para usarla, pon en $REPO/.env, en POSTGRES_PASSWORD, la contrasena con la que se creo; para empezar de cero, $again"
    fi
  fi
  ask_db_password
  env_set POSTGRES_PASSWORD "$DB_PASSWORD"
  unset DB_PASSWORD
fi
secret=$(env_get SESSION_SECRET_KEY)
if [ -z "$secret" ] || [ "$secret" = change-me-session-secret ]; then
  env_set SESSION_SECRET_KEY "$(openssl rand -hex 32)"
  info "clave de las sesiones (SESSION_SECRET_KEY): generada al azar"
fi
info "lo demas (Cloudflare, notificaciones, mapa, IA con Claude...) se configura despues en el panel, en Configuracion"

# ---------------------------------------------------------------- HTTPS
step "HTTPS del panel"
tls=$(env_get SERVER_TLS)
tls_enabled_now=0
if [ -z "$tls" ]; then
  # .env de una instalacion de antes de HTTPS: el panel sigue en HTTP hasta
  # que se active. Los agentes que hablan con http://...:8000 no se cortan:
  # con HTTPS, el puerto atiende HTTP para ellos (app/serve.py) y se pasan
  # solos a https:// con su actualizacion automatica.
  echo "    Este panel funciona por HTTP sin cifrar. Se puede pasar a HTTPS con un certificado propio."
  echo "    Los agentes ya instalados siguen reportando y se pasan solos a https:// en menos de una hora."
  if [ "$ASSUME_YES" -eq 0 ] && confirm "Activar HTTPS ahora?" S; then
    env_set SERVER_TLS true
    tls=true
    tls_enabled_now=1
  else
    env_set SERVER_TLS false
    tls=false
    info "sigue por HTTP. Para activarlo despues: Configuracion > Seguridad > HTTPS y certificado > Activar HTTPS"
  fi
fi
if [ "${tls,,}" = true ]; then
  bash scripts/tls_cert.sh | sed 's/^/    /' || die "no se pudo crear el certificado HTTPS (scripts/tls_cert.sh)"
  if [ "$tls_enabled_now" -eq 1 ] && [[ "$(env_get COMPOSE_PROFILES)" == *cloudflare* ]]; then
    echo "    Tunel de Cloudflare: sigue funcionando con http://server:8000. Para cifrar tambien ese tramo,"
    echo "    cambia el servicio del hostname publico a https://server:8000 con \"No TLS Verify\"."
  fi
else
  info "HTTPS desactivado (SERVER_TLS=false): el panel usa HTTP"
fi
scheme=http
[ "${tls,,}" = true ] && scheme=https

# ---------------------------------------------------------------- arranque
step "Levantando los contenedores (la primera vez descarga unos 11 GB: tarda varios minutos)"
docker compose up -d --build
# Un certificado nuevo con el panel ya corriendo (por ejemplo al volver a
# correr el instalador): uvicorn lo lee solo al arrancar.
[ "${tls,,}" = true ] && docker compose restart server >/dev/null 2>&1 || true

info "esperando a que el panel responda..."
up=0
for _ in $(seq 1 60); do
  if docker compose exec -T server python -c \
    "$PANEL_CHECK" \
    >/dev/null 2>&1; then
    up=1; break
  fi
  sleep 5
done
[ "$up" -eq 1 ] || die "el panel no respondio en 5 minutos: mira 'docker compose ps' y 'docker compose logs server'"
info "el panel responde"

if [ "$PULL_MODEL" -eq 1 ]; then
  model=$(env_get OLLAMA_MODEL); model=${model:-qwen2.5:3b}
  step "Modelo de IA $model (1,9 GB)"
  if docker compose exec -T ollama ollama list 2>/dev/null | awk 'NR>1 {print $1}' | grep -qx "$model"; then
    info "ya estaba descargado"
  elif ! docker compose exec -T ollama ollama pull "$model"; then
    info "Aviso: no se pudo descargar. El panel funciona igual, sin las explicaciones de la IA."
    info "Reintenta con: docker compose exec ollama ollama pull $model"
  fi
fi

# ---------------------------------------------------------------- agente local
step "Monitoreo de este servidor (agente de Shinji SOC)"
agent_url="$scheme://127.0.0.1:8000"
agent_value() { [ -f "$AGENT_DIR/.env" ] && sed -n "s/^$1=//p" "$AGENT_DIR/.env" | tail -n1 || true; }
run_agent_install() {  # url key [ca]
  local log=/var/log/shinji-soc-agent-install.log
  info "instalando el agente (tarda uno o dos minutos; detalle en $log)..."
  if bash agent/install.sh "$@" >"$log" 2>&1; then
    chmod 600 "$log"
    info "agente instalado: este servidor aparece en Monitoreo como \"$(hostname)\""
  else
    chmod 600 "$log"
    info "Aviso: no se pudo instalar el agente. El panel funciona igual. Ultimas lineas:"
    tail -n 8 "$log" | sed 's/^/      /'
    info "Se reintenta volviendo a correr este instalador."
  fi
}
agent_ca=()
[ "$scheme" = https ] && agent_ca=("$REPO/certs/ca.crt")
if [ "$INSTALL_AGENT" -eq 0 ]; then
  info "omitido (--no-agent)"
elif [ -f "$AGENT_DIR/.env" ]; then
  current_url=$(agent_value SHINJI_SOC_SERVER_URL)
  if [[ "$current_url" == http://127.0.0.1:8000 || "$current_url" == https://127.0.0.1:8000 ]] && [ "$current_url" != "$agent_url" ]; then
    # El panel paso de HTTP a HTTPS (o al reves): mismo agente, otra direccion.
    run_agent_install "$agent_url" "$(agent_value SHINJI_SOC_API_KEY)" "${agent_ca[@]}"
  else
    info "ya hay un agente en este equipo (habla con ${current_url:-?}): no se toca"
  fi
else
  key=$(docker compose exec -T server python -m app.cli local-host "$(hostname)" 2>/dev/null | tail -n1 || true)
  if [[ "$key" =~ ^[0-9a-f]{48}$ ]]; then
    run_agent_install "$agent_url" "$key" "${agent_ca[@]}"
  else
    info "Aviso: no se pudo dar de alta este servidor en el panel; el agente no se instalo."
    info "Se reintenta volviendo a correr este instalador."
  fi
  unset key
fi

# Para el boton "Activar HTTPS" del panel (si se instalo sin HTTPS) y otros
# pedidos del panel que necesitan al servidor.
bash scripts/panel_requests.sh --install >/dev/null 2>&1 \
  || info "Aviso: no se pudo instalar la unidad de pedidos del panel (sudo bash scripts/panel_requests.sh --install)."

if [ -f /etc/systemd/system/shinji-soc-update.timer ]; then
  step "Actualizacion automatica"
  info "ya estaba activada"
else
  step "Actualizacion automatica (cada hora, desde GitHub; respalda la base antes y vuelve atras si falla)"
  if confirm "Activarla?" S; then
    # Opcional: si falla, el panel ya quedo instalado igual.
    bash scripts/install_auto_update.sh \
      || info "Aviso: no se pudo activar (ver el mensaje de arriba). Se reintenta con: sudo bash scripts/install_auto_update.sh"
  else
    info "sin activar: se activa despues con sudo bash scripts/install_auto_update.sh"
  fi
fi

# ---------------------------------------------------------------- final
ip=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
bind=$(env_get SERVER_BIND)
echo
echo "================================================================"
echo " Shinji SOC instalado en $REPO"
echo "================================================================"
if [ "${bind:-0.0.0.0}" = 127.0.0.1 ]; then
  echo " Panel: solo desde este equipo (SERVER_BIND=127.0.0.1): $scheme://127.0.0.1:8000"
else
  echo " Panel: $scheme://${ip:-IP_DEL_SERVIDOR}:8000"
fi
if [ "$scheme" = https ]; then
  fp=$(openssl x509 -in certs/server/tls.crt -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)
  echo
  echo " El certificado es de una CA propia de esta instalacion: la primera vez el navegador"
  echo " avisa que no lo conoce. Comprueba que la huella SHA-256 sea esta y acepta:"
  echo "   ${fp:-(no se pudo leer: openssl x509 -in certs/server/tls.crt -noout -fingerprint -sha256)}"
  echo " Para que no avise mas, importa la CA ($scheme://${ip:-IP_DEL_SERVIDOR}:8000/ca.crt) en el equipo"
  echo " desde el que entras, o pon un certificado tuyo ($GUIDE, \"Certificado HTTPS\")."
fi
code=$(docker compose logs server 2>/dev/null | grep -o 'Codigo de instalacion: .*' | tail -n1 | sed 's/^Codigo de instalacion: //' || true)
if [ -n "$code" ]; then
  echo
  echo " Crea la cuenta super admin: abre el panel y usa este codigo de instalacion:"
  echo "   $code"
  echo " Pide MFA: ten a mano la app de autenticacion del telefono ($GUIDE, seccion 4)."
else
  echo " Ya hay cuentas creadas: entra con la tuya."
fi
echo
echo " Siguientes pasos ($GUIDE):"
echo "   - seccion 5: publicar el panel en internet con Cloudflare Tunnel (opcional)"
echo "   - seccion 6: agregar los demas servidores a vigilar (agentes)"
echo "================================================================"
