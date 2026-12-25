#!/usr/bin/env bash
# Comprueba que este equipo tenga lo que necesita el panel de Shinji SOC,
# antes de instalarlo o cuando algo no arranca. Solo mira: no instala ni
# cambia nada. Los pasos para resolver cada falta estan en
# docs/INSTALACION.md, "Preparar el servidor del panel".
#
#   sudo bash scripts/check_requirements.sh
#
# Sale con 0 si no falta nada obligatorio y con 1 si falta algo. Los avisos
# (memoria, disco, Podman instalado...) no impiden instalar.
#
# Revisa los problemas vistos en un Ubuntu 24.04 con Podman: el comando
# docker atendido por Podman (podman-docker), Docker Compose v1 en Python
# (no arranca con Python 3.12: "No module named 'distutils'") y puertos del
# panel ocupados por otro programa.
set -u

PORTS="5432 11434 8000"   # base, IA y panel (docker-compose.yml)
MIN_MEM_GB=6
MIN_DISK_GB=20
MIN_CPUS=4
GUIDE="docs/INSTALACION.md, seccion 2: Preparar el servidor del panel"

missing=0
ok()   { echo "  [OK]     $*"; }
warn() { echo "  [AVISO]  $*"; }
bad()  { echo "  [FALTA]  $*"; missing=$((missing + 1)); }
fix()  { echo "           -> $*"; }
pkg_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"; }

case "${1:-}" in
  "") ;;
  -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
  *) echo "Opcion desconocida: $1 (usa --help)" >&2; exit 2 ;;
esac
[ "$EUID" -eq 0 ] || { echo "Hay que correrlo como root (sudo)." >&2; exit 2; }

# ---------------------------------------------------------------- sistema
echo "Sistema"
[ -r /etc/os-release ] && . /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
  ubuntu:22.04|ubuntu:24.04|ubuntu:26.04|ubuntu:26.10|debian:12|debian:13)
    ok "${PRETTY_NAME:-$ID $VERSION_ID}" ;;
  *)
    warn "${PRETTY_NAME:-sistema desconocido}: la guia trae los pasos para Ubuntu 22.04, 24.04, 26.04 y 26.10, y Debian 12 y 13 (los que soporta Docker Engine)" ;;
esac
if command -v pveversion >/dev/null 2>&1; then
  warn "es un host de Proxmox VE: instala el panel en una VM, no en el host (docs/INSTALACION.md, seccion 2)"
fi
command -v systemctl >/dev/null 2>&1 && ok "systemd" \
  || warn "sin systemd: la actualizacion automatica (scripts/install_auto_update.sh) no se puede instalar"

# ---------------------------------------------------------------- programas
echo "Programas"
if command -v git >/dev/null 2>&1; then
  ok "git $(git --version | awk '{print $3}')"
else
  bad "falta git"; fix "apt install -y git"
fi

docker_ok=0
compose_v1_reported=0
if ! command -v docker >/dev/null 2>&1; then
  bad "falta Docker Engine"; fix "instalalo con los pasos de $GUIDE"
else
  server=$(docker info --format '{{.ServerVersion}}' 2>/dev/null | head -n1)
  major=${server%%.*}
  case "$major" in ''|*[!0-9]*) major=0 ;; esac
  if docker --version 2>&1 | grep -qi podman; then
    # /usr/bin/docker del paquete podman-docker: un atajo a podman.
    bad "el comando docker es Podman ($(docker --version 2>/dev/null | head -n1)), no Docker Engine"
    fix "sigue 'Si el equipo tiene Podman' en $GUIDE"
  elif [ -z "$server" ]; then
    bad "el comando docker existe pero no hay un servicio de Docker que responda"
    fix "systemctl enable --now docker; si sigue igual: systemctl status docker"
  elif [ "$major" -lt 20 ] || docker version 2>/dev/null | grep -qi podman; then
    # Docker Engine numera 20, 23... 29; Podman va por la 4 o la 5.
    bad "el comando docker lo atiende Podman ($server), no Docker Engine"
    fix "sigue 'Si el equipo tiene Podman' en $GUIDE"
  else
    ok "Docker Engine $server"
    docker_ok=1
  fi
fi

if command -v docker >/dev/null 2>&1; then
  compose=$(docker compose version --short 2>/dev/null | head -n1)
  compose=${compose#v}
  case "$compose" in
    [2-9].*|[1-9][0-9].*) ok "Docker Compose $compose" ;;
    1.*) bad "Docker Compose $compose es la version 1 (Python): no arranca con Python 3.12 y el panel usa la v2"
         fix "apt remove docker-compose && apt install -y docker-compose-plugin" ;;
    *)   if pkg_installed docker-compose; then
           # Con podman-docker, "docker compose" llama al docker-compose v1.
           bad "'docker compose' no responde: usa Docker Compose v1 (paquete docker-compose), que no arranca con Python 3.12"
           fix "apt remove docker-compose && apt install -y docker-compose-plugin"
           compose_v1_reported=1
         else
           bad "falta Docker Compose v2 ('docker compose version' no responde)"
           fix "apt install -y docker-compose-plugin"
         fi ;;
  esac
fi

# Restos de Podman que se quedan con el comando o el socket de Docker.
if pkg_installed podman-docker; then
  bad "esta instalado podman-docker: hace que el comando docker use Podman"
  fix "apt remove podman-docker"
fi
if [ -L /run/docker.sock ]; then
  bad "/run/docker.sock es un enlace a $(readlink /run/docker.sock), no el socket de Docker Engine"
  fix "rm /run/docker.sock && systemctl restart docker.socket docker"
fi
if command -v podman >/dev/null 2>&1; then
  containers=$(podman ps -aq 2>/dev/null | wc -l)
  if [ "$containers" -gt 0 ]; then
    warn "Podman tiene $containers contenedor(es): si son de un intento anterior del panel, retienen sus puertos"
    fix "podman ps -a  (y si son del panel: podman rm -af)"
  else
    warn "Podman esta instalado: no molesta mientras no atienda el comando docker; si no lo usas, apt remove podman"
  fi
fi
if pkg_installed docker-compose && [ "$compose_v1_reported" -eq 0 ]; then
  warn "esta instalado docker-compose (Compose v1); el panel usa 'docker compose' (v2). Si no lo usas: apt remove docker-compose"
fi

# ---------------------------------------------------------------- puertos
echo "Puertos del panel"
if ! command -v ss >/dev/null 2>&1; then
  warn "sin el comando ss (paquete iproute2): no se revisan los puertos"
else
  for port in $PORTS; do
    lines=$(ss -Hltnp "sport = :$port" 2>/dev/null)
    if [ -z "$lines" ]; then
      ok "$port libre"
      continue
    fi
    who=$(printf '%s\n' "$lines" | grep -o 'users:(("[^"]*"' | cut -d'"' -f2 | sort -u | paste -sd, -)
    where=$(printf '%s\n' "$lines" | awk '{print $4}' | sort -u | paste -sd' ' -)
    case "$who" in
      docker-proxy) warn "$port lo usa Docker ($where): si es el panel ya corriendo, esta bien" ;;
      *) bad "$port ocupado por ${who:-otro programa} en $where"
         case "$who" in
           *postgres*) fix "si no usas ese PostgreSQL: systemctl disable --now postgresql; si lo usas, cambia el puerto del panel (docs/INSTALACION.md, seccion 12)" ;;
           *conmon*|*podman*|*rootlessport*) fix "son contenedores de Podman: podman rm -af" ;;
           *) fix "detén ese programa o cambia el puerto del panel (docs/INSTALACION.md, seccion 12)" ;;
         esac ;;
    esac
  done
fi

# ---------------------------------------------------------------- recursos
echo "Recursos (minimos de docs/INSTALACION.md, seccion 2)"
mem_kb=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null)
if [ -n "$mem_kb" ]; then
  mem_gb=$(awk -v k="$mem_kb" 'BEGIN {printf "%.1f", k / 1048576}')
  if [ "$mem_kb" -ge $((MIN_MEM_GB * 1048576)) ]; then
    ok "memoria disponible: $mem_gb GB"
  else
    warn "memoria disponible: $mem_gb GB (minimo $MIN_MEM_GB GB; la IA local sola ocupa unos 3,4 GB)"
  fi
fi
data_dir=/var/lib/docker
[ "$docker_ok" -eq 1 ] && data_dir=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || echo /var/lib/docker)
probe=$data_dir
while [ ! -d "$probe" ] && [ "$probe" != / ]; do probe=$(dirname "$probe"); done
disk_gb=$(df -BG --output=avail "$probe" 2>/dev/null | tail -n1 | tr -dc '0-9')
if [ -n "$disk_gb" ]; then
  if [ "$disk_gb" -ge "$MIN_DISK_GB" ]; then
    ok "disco libre para Docker ($data_dir): $disk_gb GB"
  else
    warn "disco libre para Docker ($data_dir): $disk_gb GB (minimo $MIN_DISK_GB GB: imagenes 11,5 GB y el modelo 1,9 GB)"
  fi
fi
cpus=$(nproc 2>/dev/null || echo 0)
if [ "$cpus" -ge "$MIN_CPUS" ]; then
  ok "$cpus nucleos"
else
  warn "$cpus nucleos (minimo $MIN_CPUS: la IA corre en CPU)"
fi

# ---------------------------------------------------------------- red
echo "Red (nombres que el panel resuelve al instalarse)"
for host in github.com registry-1.docker.io registry.ollama.ai; do
  if getent hosts "$host" >/dev/null 2>&1; then
    ok "$host"
  else
    warn "$host no se resuelve: revisa el DNS de este equipo (resolvectl status)"
  fi
done

echo
if [ "$missing" -eq 0 ]; then
  # scripts/install.sh lo llama y sigue solo: ahi no se manda a la guia.
  if [ -n "${SHINJI_SOC_INSTALLER:-}" ]; then
    echo "Listo: no falta nada obligatorio."
  else
    echo "Listo: no falta nada obligatorio. Sigue con docs/INSTALACION.md, seccion 3."
  fi
  exit 0
fi
echo "Falta(n) $missing cosa(s) obligatoria(s): resuelvelas con lo indicado en cada una ($GUIDE)."
exit 1
