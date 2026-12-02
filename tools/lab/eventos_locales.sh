#!/usr/bin/env bash
# Simula, EN UN SERVIDOR DE LABORATORIO con el agente instalado, los eventos
# del propio host que Shinji SOC debe detectar. Deja todo como estaba al
# terminar (borra la cuenta de prueba y cierra el puerto).
#
#   sudo bash eventos_locales.sh [--uid0]
#
# Eventos que genera (ver docs/PRUEBAS.md):
#   1. Puerto nuevo abierto por una herramienta de red (nc)  critico
#   2. Cuenta de usuario nueva                               advertencia
#   3. sudo de una cuenta sin permiso                        critico
#   4. Usuario agregado al grupo sudo                        critico
#   5. (--uid0) Cuenta con UID 0, otra cuenta root           critico
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Correr con sudo." >&2
  exit 1
fi
if [ ! -d /opt/shinji-soc-agent ]; then
  echo "No esta el agente de Shinji SOC (/opt/shinji-soc-agent): nada lo detectaria." >&2
  exit 1
fi
UID0=0
[ "${1:-}" = "--uid0" ] && UID0=1

USER_PRUEBA="shinji-prueba"
PORT=4444
NC_PID=""
limpiar() {
  [ -n "$NC_PID" ] && kill "$NC_PID" 2>/dev/null || true
  id "$USER_PRUEBA" >/dev/null 2>&1 && userdel -r "$USER_PRUEBA" 2>/dev/null || true
  # -f: fuerza el borrado aunque comparta el UID 0 con root.
  id shinjitoor >/dev/null 2>&1 && userdel -f shinjitoor 2>/dev/null || true
}
trap limpiar EXIT
paso() { printf '\n== %s\n' "$*"; }

paso "1. Puerto $PORT abierto con nc durante 2 minutos"
if command -v nc >/dev/null; then
  # El agente revisa los puertos cada minuto: tiene que seguir abierto.
  timeout 120 nc -l "$PORT" >/dev/null 2>&1 &
  NC_PID=$!
  echo "nc escuchando en $PORT (PID $NC_PID)"
else
  echo "Sin nc: apt install netcat-openbsd para probar este evento"
fi

paso "2. Cuenta nueva $USER_PRUEBA"
useradd -m -s /bin/bash "$USER_PRUEBA"
echo "$USER_PRUEBA:$(head -c 18 /dev/urandom | base64)" | chpasswd

paso "3. sudo de $USER_PRUEBA, que no tiene permiso"
su - "$USER_PRUEBA" -c "echo clave-incorrecta | sudo -S -k true" >/dev/null 2>&1 || true
echo "sudo rechazado (queda 'user NOT in sudoers' en el journal)"

paso "4. $USER_PRUEBA al grupo sudo"
usermod -aG sudo "$USER_PRUEBA"

if [ "$UID0" = 1 ]; then
  paso "5. Cuenta shinjitoor con UID 0 (se borra al terminar)"
  useradd -o -u 0 -g 0 -M -s /usr/sbin/nologin shinjitoor
fi

echo
echo "Esperando a que el agente vea el puerto (hasta 2 minutos)..."
[ -n "$NC_PID" ] && wait "$NC_PID" 2>/dev/null || true
echo "Listo: se borro la cuenta de prueba y se cerro el puerto. Revisa Seguridad > Alertas."
