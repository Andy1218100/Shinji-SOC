#!/usr/bin/env bash
# Genera install.sh embebiendo el contenido de todos los archivos del
# agente, para que install.sh sea autocontenido: alcanza con transferir
# ese UNICO archivo a un servidor nuevo, no hace falta mandar la carpeta
# agent/ entera (ni scp -r, ni armar un zip a mano).
#
# Esto es una herramienta de build, no se instala en el servidor. Correr
# este script despues de tocar cualquier archivo fuente del agente (los
# .py, requirements.txt, kill_process.sh, config.example.yaml, los
# archivos de fail2ban, el sudoers o el .service) y commitear el
# install.sh resultante -- el contenido embebido no se actualiza solo.
set -euo pipefail
cd "$(dirname "$0")"

OUT="install.sh"
_n=0

emit_file() {
  local src="$1" dest="$2" mode="${3:-}"
  _n=$((_n + 1))
  local delim="SHINJISOC_EMBED_${_n}_EOF"
  {
    echo "mkdir -p \"\$(dirname \"$dest\")\""
    echo "cat > \"$dest\" <<'${delim}'"
    # Sin CR: una copia de trabajo en Windows puede tener CRLF y el archivo
    # se instala en Linux.
    tr -d '\r' < "$src"
    echo "${delim}"
    if [[ -n "$mode" ]]; then
      echo "chmod $mode \"$dest\""
    fi
    echo
  } >> "$OUT"
}

cat > "$OUT" <<'HEAD_EOF'
#!/usr/bin/env bash
# Instala el agente de Shinji SOC en un servidor Linux (Debian/Ubuntu).
# Autocontenido: alcanza con este archivo, no hace falta nada mas de este
# repo en el servidor. Generado por _build_install.sh -- no editar a mano
# los archivos embebidos de aca abajo, editar el fuente real en agent/ y
# volver a generar.
# Uso: sudo bash install.sh <server_url> <api_key>
set -euo pipefail

SERVER_URL="${1:?Falta server_url, ej: http://10.0.0.5:8000}"
API_KEY="${2:?Falta api_key del host (se genera al crear el host en el servidor)}"
INSTALL_DIR="/opt/shinji-soc-agent"
# Opcional: certificado raiz de una CA propia, si el panel usa HTTPS con un
# certificado que no es publico (con Cloudflare Tunnel no hace falta; ver
# docs/AGENTE.md). Para conservarlo al reinstalar hay que pasarlo como
# tercer argumento ("${SHINJI_SOC_CA_FILE:-}" despues de ". .env"): las
# variables de un ". .env" no llegan a este script porque no se exportan.
CA_FILE="${3:-${SHINJI_SOC_CA_FILE:-}}"
if [ -n "$CA_FILE" ] && [ ! -f "$CA_FILE" ]; then
  echo "No existe el certificado $CA_FILE" >&2
  exit 1
fi

if [[ $EUID -ne 0 ]]; then
  echo "Este script debe ejecutarse como root (sudo)." >&2
  exit 1
fi

# El proyecto se llamaba "Prox Secure": un agente de entonces usa otro
# usuario, servicio y carpeta, y quedarian los dos corriendo. Se quita
# primero con uninstall.sh (que reconoce los dos nombres).
if [ -d /opt/prox-secure-agent ] || [ -f /etc/systemd/system/prox-secure-agent.service ]; then
  echo "Hay un agente instalado con el nombre anterior (Prox Secure, en /opt/prox-secure-agent)." >&2
  echo "Quitalo primero y despues vuelve a correr este instalador:" >&2
  echo "  sudo grep API_KEY /opt/prox-secure-agent/.env    # anota la API key para reusarla" >&2
  echo "  sudo bash uninstall.sh --yes                     # el uninstall.sh de esta version" >&2
  exit 1
fi

# Dependencias del sistema. Se instalan siempre (apt no reinstala lo que
# ya esta, es rapido) en vez de detectar que falta uno por uno -- asi se
# evita el problema clasico de Debian donde python3 esta pero el modulo
# venv/pip no, porque van en paquetes separados (python3-venv, python3-pip).
# "sudo" se incluye a proposito: en hosts tipo hipervisor (Proxmox VE y
# similares, donde todo se maneja como root directamente) suele no venir
# instalado, y sin el no existe "visudo" (lo necesitamos mas abajo para
# validar el sudoers acotado del agente) ni funciona el bloqueo/kill/
# otorgamiento de acceso a logs aprobado desde el dashboard (commands.py
# invoca "sudo" en tiempo real). "acl" trae setfacl, que usa
# grant_log_access.sh para dar lectura puntual sin tocar duenos/permisos.
echo "Instalando dependencias del sistema (python3, venv, pip, sudo, fail2ban, acl, iproute2)..."
apt-get update -y
apt-get install -y python3 python3-venv python3-pip sudo fail2ban acl iproute2

id -u shinji-soc &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin shinji-soc
# Grupo "adm": en Debian/Ubuntu es el dueno de lectura de /var/log/nginx,
# /var/log/apache2, etc. Sin esto, los logs que el agente autodetecta
# (ver discovery.py) existen pero no los puede leer.
usermod -aG adm shinji-soc

mkdir -p "$INSTALL_DIR"

echo "Escribiendo los archivos del agente en $INSTALL_DIR..."
HEAD_EOF

emit_file "commands.py"          '$INSTALL_DIR/commands.py'
emit_file "conn_watch.py"        '$INSTALL_DIR/conn_watch.py'
emit_file "config.py"            '$INSTALL_DIR/config.py'
emit_file "discovery.py"         '$INSTALL_DIR/discovery.py'
emit_file "inventory.py"         '$INSTALL_DIR/inventory.py'
emit_file "auth_watch.py"        '$INSTALL_DIR/auth_watch.py'
emit_file "log_tailer.py"        '$INSTALL_DIR/log_tailer.py'
emit_file "main.py"              '$INSTALL_DIR/main.py'
emit_file "metrics.py"           '$INSTALL_DIR/metrics.py'
emit_file "process_watch.py"     '$INSTALL_DIR/process_watch.py'
emit_file "proc_context.py"      '$INSTALL_DIR/proc_context.py'
emit_file "waf_watch.py"         '$INSTALL_DIR/waf_watch.py'
emit_file "requirements.txt"     '$INSTALL_DIR/requirements.txt'
emit_file "kill_process.sh"      '$INSTALL_DIR/kill_process.sh' 755
emit_file "grant_log_access.sh"  '$INSTALL_DIR/grant_log_access.sh' 755
# Desinstalador como comando del sistema (shinji-soc-uninstall): queda fuera
# de $INSTALL_DIR porque ese directorio es lo que borra.
emit_file "uninstall.sh"         '/usr/local/sbin/shinji-soc-uninstall' 755
# WAF opcional (no se instala solo): sudo shinji-soc-waf instalar
emit_file "waf.sh"               '/usr/local/sbin/shinji-soc-waf' 755
# Actualizacion automatica desde GitHub (temporizador de systemd, cada hora).
emit_file "update_agent.sh"      '/usr/local/sbin/shinji-soc-agent-update' 755
emit_file "shinji-soc-agent-update.service" '/etc/systemd/system/shinji-soc-agent-update.service'
emit_file "shinji-soc-agent-update.timer"   '/etc/systemd/system/shinji-soc-agent-update.timer'

cat >> "$OUT" <<'MID_EOF'
if [[ ! -f "$INSTALL_DIR/config.yaml" ]]; then
MID_EOF

emit_file "config.example.yaml"  '$INSTALL_DIR/config.yaml'

cat >> "$OUT" <<'MID2_EOF'
  echo "Creado $INSTALL_DIR/config.yaml con valores de ejemplo."
  echo "Editalo para activar log_paths/service_users a mano si el autodescubrimiento no alcanza."
fi

python3 -m venv "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install --no-cache-dir -r "$INSTALL_DIR/requirements.txt"

cat > "$INSTALL_DIR/.env" <<EOF
SHINJI_SOC_SERVER_URL=${SERVER_URL}
SHINJI_SOC_API_KEY=${API_KEY}
EOF
if [ -n "$CA_FILE" ]; then
  if [ "$(realpath "$CA_FILE")" != "$INSTALL_DIR/ca.crt" ]; then
    cp "$CA_FILE" "$INSTALL_DIR/ca.crt"
  fi
  echo "SHINJI_SOC_CA_FILE=$INSTALL_DIR/ca.crt" >> "$INSTALL_DIR/.env"
  echo "Usando la CA de $CA_FILE para verificar el HTTPS del servidor."
fi
# Los archivos del agente son de root y el agente solo los lee. Antes eran
# del usuario shinji-soc: podia reescribir kill_process.sh o el pip del venv,
# que corren como root (por sudo o al reinstalar/actualizar).
chown -R root:shinji-soc "$INSTALL_DIR"
chmod -R u=rwX,g=rX,o= "$INSTALL_DIR"
chmod 600 "$INSTALL_DIR/.env"

# Lo que el agente escribe (hasta donde leyo cada log) va aparte. Se mueve
# lo de una instalacion anterior para no releer ni saltear lineas.
STATE_DIR=/var/lib/shinji-soc-agent
mkdir -p "$STATE_DIR"
for f in log_state.json auth_state.json waf_state.json; do
  if [ -f "$INSTALL_DIR/$f" ] && [ ! -L "$INSTALL_DIR/$f" ] && [ ! -e "$STATE_DIR/$f" ]; then
    mv "$INSTALL_DIR/$f" "$STATE_DIR/$f"
  fi
  rm -f "$INSTALL_DIR/$f"
done
chown -R shinji-soc:shinji-soc "$STATE_DIR"
chmod 750 "$STATE_DIR"

# fail2ban: jail dedicado para los bloqueos del panel (tope de 1 semana)
MID2_EOF

emit_file "fail2ban/filter.d/shinjisoc.conf" '/etc/fail2ban/filter.d/shinjisoc.conf'
emit_file "fail2ban/jail.d/shinjisoc.conf"   '/etc/fail2ban/jail.d/shinjisoc.conf'

cat >> "$OUT" <<'MID3_EOF'
# El jail no lee logs (solo recibe bloqueos manuales), pero fail2ban exige
# que el logpath exista. Antes era /var/log/auth.log, que no existe en
# Proxmox VE 8+ (sin rsyslog): el jail no arrancaba y bloquear no hacia nada.
touch /var/log/shinji-soc-fail2ban.log
systemctl enable --now fail2ban
systemctl restart fail2ban
# Sin esto un error de configuracion pasaba en silencio: fail2ban arranca,
# falla al cargar los jails y se cierra, y "Bloquear IP" no hace nada.
sleep 2
if systemctl is-active --quiet fail2ban && fail2ban-client status shinjisoc >/dev/null 2>&1; then
  echo "fail2ban activo con el jail shinjisoc (bloqueos desde el panel)."
else
  echo "AVISO: fail2ban no quedo activo, los bloqueos de IP desde el panel no van a funcionar." >&2
  echo "       Revisa: fail2ban-client -t; tail -n 30 /var/log/fail2ban.log" >&2
fi

# sudo acotado: solo fail2ban-client (banip/unbanip) y el wrapper de kill
MID3_EOF

emit_file "sudoers/shinji-soc-agent" '/etc/sudoers.d/shinji-soc-agent' 440

cat >> "$OUT" <<'MID4_EOF'
visudo -c -f /etc/sudoers.d/shinji-soc-agent
MID4_EOF

emit_file "shinji-soc-agent.service" '/etc/systemd/system/shinji-soc-agent.service'

cat >> "$OUT" <<'TAIL_EOF'
systemctl daemon-reload
systemctl enable shinji-soc-agent

# Actualizacion automatica: queda activada salvo que se haya desactivado
# antes (shinji-soc-agent-update --desactivar); reinstalar no la reactiva.
UPDATE_CONF=/etc/default/shinji-soc-agent-update
if [ ! -f "$UPDATE_CONF" ]; then
  cat > "$UPDATE_CONF" <<'UPD_EOF'
# Actualizacion automatica del agente (shinji-soc-agent-update).
# 1 = revisa cada hora en GitHub; 0 = desactivada.
SHINJI_SOC_AUTO_UPDATE=1
# De donde se baja el instalador (por defecto, la rama main del repositorio
# oficial). Descomentar para usar un fork propio:
#SHINJI_SOC_UPDATE_URL=https://raw.githubusercontent.com/USUARIO/Shinji-SOC/main/agent/install.sh
UPD_EOF
  chmod 644 "$UPDATE_CONF"
fi
# Version instalada: el hash de este instalador (el actualizador lo compara
# con el de GitHub para saber si hay una version nueva).
mkdir -p /var/lib/shinji-soc-agent-update
chmod 755 /var/lib/shinji-soc-agent-update
if [ -f "$0" ]; then
  sha256sum "$0" | cut -d' ' -f1 > /var/lib/shinji-soc-agent-update/installed.sha256
fi
if grep -q '^SHINJI_SOC_AUTO_UPDATE=0' "$UPDATE_CONF"; then
  echo "Actualizacion automatica: desactivada (shinji-soc-agent-update --activar para activarla)."
else
  systemctl enable --now shinji-soc-agent-update.timer
  echo "Actualizacion automatica: activada (revisa cada hora en GitHub)."
fi
# restart (no start): si install.sh se re-corre sobre un agente que ya
# estaba activo, "start" no hace nada y el proceso se queda sin el grupo
# "adm" recien agregado hasta el proximo reinicio manual.
systemctl restart shinji-soc-agent

echo "Agente instalado y corriendo. Ver logs: journalctl -u shinji-soc-agent -f"
TAIL_EOF

chmod +x "$OUT"
echo "Generado $OUT ($(wc -l < "$OUT") lineas)."
