#!/usr/bin/env bash
# Actualizacion automatica del agente de Shinji SOC desde GitHub.
#
# El instalador lo deja como comando (shinji-soc-agent-update) y un
# temporizador de systemd lo corre cada hora, con un retraso al azar de
# hasta 15 minutos.
#
# El agente sigue la version del panel: pregunta al panel que version del
# agente tiene (el hash de su agent/install.sh) y, si es distinta de la
# instalada, baja agent/install.sh de GitHub (rama main) y lo instala solo
# si su hash coincide con el del panel. Con el panel sin actualizar, el
# agente espera; el panel nunca entrega codigo, solo dice que version.
# Instala con la misma direccion del panel y la misma API key. Uso (root):
#
#   shinji-soc-agent-update              revisa y actualiza si hay version nueva
#   shinji-soc-agent-update --estado     version instalada y ultima revision
#   shinji-soc-agent-update --desactivar sin actualizacion automatica
#   shinji-soc-agent-update --activar    con actualizacion automatica (cada hora)
#   shinji-soc-agent-update --reintentar vuelve a probar una version que fallo
#
# Configuracion: /etc/default/shinji-soc-agent-update (no la pisa el
# instalador). SHINJI_SOC_UPDATE_URL cambia de donde se baja el instalador,
# por ejemplo para usar un fork propio.

set -uo pipefail

INSTALL_DIR=/opt/shinji-soc-agent
CONF=/etc/default/shinji-soc-agent-update
STATE_DIR=/var/lib/shinji-soc-agent-update
DEFAULT_URL=https://raw.githubusercontent.com/Andy1218100/Shinji-SOC/main/agent/install.sh
TIMER=shinji-soc-agent-update.timer
MAX_BYTES=5000000

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }

conf_value() {
  # Sin "source": se lee la linea, no se ejecuta nada del archivo.
  sed -n "s/^$1=//p" "$CONF" 2>/dev/null | tail -n 1 | tr -d '"'"'"'\r'
}

set_conf() {
  local key=$1 value=$2
  touch "$CONF"
  if grep -q "^$key=" "$CONF"; then
    sed -i "s|^$key=.*|$key=$value|" "$CONF"
  else
    echo "$key=$value" >> "$CONF"
  fi
}

write_status() {
  # status.json lo lee el agente para mostrarlo en el panel.
  local result=$1 message=$2
  mkdir -p "$STATE_DIR"
  python3 - "$STATE_DIR/status.json" "$result" "$message" "$(auto_enabled && echo 1 || echo 0)" <<'PY'
import json, sys, datetime
path, result, message, auto = sys.argv[1:5]
with open(path + ".tmp", "w", encoding="utf-8") as fh:
    json.dump({"last_check": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
               "result": result, "message": message[:300], "auto": auto == "1"}, fh)
import os
os.chmod(path + ".tmp", 0o644)
os.replace(path + ".tmp", path)
PY
}

auto_enabled() { [ "$(conf_value SHINJI_SOC_AUTO_UPDATE)" != "0" ]; }

installed_hash() { cat "$STATE_DIR/installed.sha256" 2>/dev/null | head -c 64; }

env_value() {
  # El .env es de root (lo escribe el instalador); igual no se ejecuta.
  sed -n "s/^$1=//p" "$INSTALL_DIR/.env" 2>/dev/null | tail -n 1 | tr -d '\r'
}

panel_version() {
  # Hash del instalador que tiene el panel y, si el panel usa HTTPS con la
  # CA de su instalacion, la huella de esa CA: "HASH HUELLA", con "-" en lo
  # que el panel no informa. Codigo 2 si no responde. La API key va por
  # variable de entorno, no en la linea de comandos.
  PANEL_URL="$1" PANEL_KEY="$2" PANEL_CA="$3" python3 - <<'PY'
import json, os, re, ssl, sys, urllib.error, urllib.request
url = os.environ["PANEL_URL"].rstrip("/") + "/api/v1/agent/version"
ctx = ssl.create_default_context(cafile=os.environ.get("PANEL_CA") or None)
req = urllib.request.Request(url, headers={"X-API-Key": os.environ["PANEL_KEY"],
                                           "User-Agent": "shinji-soc-agent-update"})
try:
    with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
        data = json.load(resp) or {}
except urllib.error.HTTPError as exc:
    if exc.code == 404:
        data = {}
    else:
        print(f"el panel respondio {exc.code}", file=sys.stderr)
        sys.exit(2)
except Exception as exc:
    print(str(exc)[:200], file=sys.stderr)
    sys.exit(2)
def sha(key):
    value = str(data.get(key) or "")
    return value if re.fullmatch(r"[0-9a-f]{64}", value) else "-"
print(sha("installer_sha256"), sha("https_ca_sha256"))
PY
}

migrate_https() {
  # El panel paso a HTTPS y el agente todavia llega por http://: baja la CA
  # del panel, comprueba que sea la que anuncio (por el mismo canal con la
  # API key), prueba https:// con ella y recien entonces cambia la
  # direccion. Si algo no da (por ejemplo, el nombre que usa el agente no
  # esta en el certificado), sigue por http:// como hasta ahora.
  local want=$1 base https_url ca got
  base=${server_url%/}
  https_url="https://${base#http://}"
  ca="$TMP_DIR/panel-ca.crt"
  if ! download "$base/ca.crt" "$ca" 2>/dev/null; then
    log "El panel usa HTTPS pero no se pudo bajar su CA; sigue por http://"
    return 1
  fi
  got=$(sha256sum "$ca" | cut -d' ' -f1)
  if [ "$got" != "$want" ]; then
    log "La CA que entrego el panel no es la que anuncio; sigue por http://"
    return 1
  fi
  if ! panel_version "$https_url" "$api_key" "$ca" >/dev/null 2>"$TMP_DIR/err"; then
    log "El panel no responde por $https_url con su CA ($(head -c 150 "$TMP_DIR/err")); sigue por http://"
    return 1
  fi
  install -m 644 -o root -g root "$ca" "$INSTALL_DIR/ca.crt" || return 1
  sed -i "s|^SHINJI_SOC_SERVER_URL=.*|SHINJI_SOC_SERVER_URL=$https_url|" "$INSTALL_DIR/.env"
  if grep -q '^SHINJI_SOC_CA_FILE=' "$INSTALL_DIR/.env"; then
    sed -i "s|^SHINJI_SOC_CA_FILE=.*|SHINJI_SOC_CA_FILE=$INSTALL_DIR/ca.crt|" "$INSTALL_DIR/.env"
  else
    echo "SHINJI_SOC_CA_FILE=$INSTALL_DIR/ca.crt" >> "$INSTALL_DIR/.env"
  fi
  systemctl restart shinji-soc-agent 2>/dev/null || true
  server_url=$https_url
  ca_file="$INSTALL_DIR/ca.crt"
  log "El panel usa HTTPS: el agente ahora habla con $https_url"
}

download() {
  local url=$1 out=$2
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --max-time 120 --max-filesize "$MAX_BYTES" -A "shinji-soc-agent-update" "$url" -o "$out"
  else
    python3 - "$url" "$out" "$MAX_BYTES" <<'PY'
import sys, urllib.request
url, out, limit = sys.argv[1], sys.argv[2], int(sys.argv[3])
req = urllib.request.Request(url, headers={"User-Agent": "shinji-soc-agent-update"})
with urllib.request.urlopen(req, timeout=120) as resp:
    data = resp.read(limit + 1)
if len(data) > limit:
    sys.exit("archivo demasiado grande")
open(out, "wb").write(data)
PY
  fi
}

cmd_estado() {
  local h url
  h=$(installed_hash)
  url=$(conf_value SHINJI_SOC_UPDATE_URL)
  echo "Version instalada: ${h:0:12}"
  [ -n "$h" ] || echo "  (desconocida: instalado antes de la actualizacion automatica)"
  if auto_enabled; then echo "Actualizacion automatica: activada (cada hora)"; else echo "Actualizacion automatica: desactivada"; fi
  echo "Temporizador: $(systemctl is-enabled "$TIMER" 2>/dev/null || echo no-instalado)"
  echo "Origen: ${url:-$DEFAULT_URL}"
  if [ -f "$STATE_DIR/status.json" ]; then
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("Ultima revision:", d.get("last_check"), "-", d.get("result"), "-", d.get("message"))' "$STATE_DIR/status.json"
  fi
}

cmd_activar() {
  set_conf SHINJI_SOC_AUTO_UPDATE 1
  systemctl enable --now "$TIMER"
  write_status activada "actualizacion automatica activada"
  echo "Actualizacion automatica activada: revisa cada hora."
}

cmd_desactivar() {
  set_conf SHINJI_SOC_AUTO_UPDATE 0
  systemctl disable --now "$TIMER" 2>/dev/null || true
  write_status desactivada "actualizacion automatica desactivada"
  echo "Actualizacion automatica desactivada. Para actualizar a mano: shinji-soc-agent-update --reintentar"
}

cmd_revisar() {
  local retry=$1 url new_hash old_hash server_url api_key ca_file tmp wanted https_ca rc
  local re_url='^https?://[A-Za-z0-9._~:/%+-]+$' re_panel='^https?://[][A-Za-z0-9._~:/%+-]+$'
  url=$(conf_value SHINJI_SOC_UPDATE_URL)
  url=${url:-$DEFAULT_URL}
  [[ "$url" =~ $re_url ]] || { log "URL de actualizacion invalida: $url"; write_status error "URL de actualizacion invalida"; return 1; }

  server_url=$(env_value SHINJI_SOC_SERVER_URL)
  api_key=$(env_value SHINJI_SOC_API_KEY)
  ca_file=$(env_value SHINJI_SOC_CA_FILE)
  [[ "$server_url" =~ $re_panel ]] || { write_status error "direccion del panel invalida en $INSTALL_DIR/.env"; return 1; }
  [[ "$api_key" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || { write_status error "API key invalida en $INSTALL_DIR/.env"; return 1; }
  if [ -n "$ca_file" ]; then
    # Solo el certificado que guarda el propio instalador, y sin enlaces.
    if [ "$ca_file" != "$INSTALL_DIR/ca.crt" ] || [ -L "$ca_file" ] || [ ! -f "$ca_file" ]; then
      write_status error "certificado invalido en $INSTALL_DIR/.env"
      return 1
    fi
  fi

  tmp=$(mktemp -d /tmp/shinji-soc-update.XXXXXX) || return 1
  TMP_DIR=$tmp

  # 1. Que version tiene el panel.
  wanted=$(panel_version "$server_url" "$api_key" "$ca_file" 2>"$tmp/err"); rc=$?
  if [ "$rc" -ne 0 ]; then
    log "No se pudo consultar al panel: $(head -c 200 "$tmp/err")"
    write_status error "no se pudo consultar al panel"
    return 1
  fi
  read -r wanted https_ca <<< "$wanted"
  [ "$wanted" = "-" ] && wanted=""
  [ "${https_ca:--}" = "-" ] && https_ca=""
  if [ -n "$https_ca" ] && [ -z "$ca_file" ] && [[ "$server_url" == http://* ]]; then
    migrate_https "$https_ca" || true
  fi
  old_hash=$(installed_hash)
  if [ -z "$wanted" ]; then
    log "El panel no informa la version del agente (panel anterior o sin la carpeta agent/ montada); no se actualiza"
    write_status esperando "el panel no informa la version del agente: actualiza el panel"
    return 0
  fi
  if [ "$wanted" = "$old_hash" ]; then
    log "El agente esta en la version del panel (${wanted:0:12})"
    write_status ok "al dia con el panel"
    return 0
  fi

  if ! download "$url" "$tmp/install.sh" 2>"$tmp/err"; then
    log "No se pudo bajar el instalador: $(head -c 200 "$tmp/err")"
    write_status error "no se pudo bajar el instalador de $url"
    return 1
  fi
  # Que sea el instalador del agente y no una pagina de error o un archivo cortado.
  if [ "$(head -c 19 "$tmp/install.sh")" != "#!/usr/bin/env bash" ] \
      || ! grep -q '^INSTALL_DIR="/opt/shinji-soc-agent"$' "$tmp/install.sh" \
      || ! bash -n "$tmp/install.sh" 2>/dev/null; then
    log "Lo descargado no es un instalador valido del agente; no se instala"
    write_status error "lo descargado no es un instalador valido"
    return 1
  fi

  # 2. Solo se instala lo que el panel tiene: si GitHub va por otra version
  #    (el panel todavia no se actualizo, o ya avanzo), se espera.
  new_hash=$(sha256sum "$tmp/install.sh" | cut -d' ' -f1)
  if [ "$new_hash" != "$wanted" ]; then
    log "GitHub tiene la version ${new_hash:0:12} y el panel la ${wanted:0:12}: se espera a que coincidan"
    write_status esperando "GitHub (${new_hash:0:12}) y el panel (${wanted:0:12}) tienen versiones distintas; se espera a que coincidan"
    return 0
  fi
  if [ "$retry" = 0 ] && [ "$new_hash" = "$(cat "$STATE_DIR/failed.sha256" 2>/dev/null)" ]; then
    log "La version ${new_hash:0:12} ya fallo al instalarse; se omite (shinji-soc-agent-update --reintentar)"
    write_status error "la version ${new_hash:0:12} fallo al instalarse; se reintenta con --reintentar o cuando haya otra"
    return 1
  fi

  log "Version nueva del agente (${old_hash:0:12} -> ${new_hash:0:12}): instalando"
  if bash "$tmp/install.sh" "$server_url" "$api_key" "$ca_file" >"$tmp/out" 2>&1; then
    rm -f "$STATE_DIR/failed.sha256"
    # El instalador guarda su propio hash; por si fue uno anterior a eso:
    echo "$new_hash" > "$STATE_DIR/installed.sha256"
    log "Agente actualizado a ${new_hash:0:12}"
    write_status ok "actualizado a ${new_hash:0:12}"
    return 0
  fi
  echo "$new_hash" > "$STATE_DIR/failed.sha256"
  log "Fallo la instalacion de ${new_hash:0:12}. Ultimas lineas:"
  tail -n 15 "$tmp/out"
  write_status error "fallo la instalacion de ${new_hash:0:12}: $(tail -n 2 "$tmp/out" | tr '\n' ' ')"
  return 1
}

TMP_DIR=""
cleanup() { [ -n "$TMP_DIR" ] && rm -rf "$TMP_DIR"; }

main() {
  local action=${1:---revisar}
  trap cleanup EXIT
  [ "$(id -u)" -eq 0 ] || { echo "Error: ejecuta con sudo o como root" >&2; return 1; }
  mkdir -p "$STATE_DIR"
  chmod 755 "$STATE_DIR"
  case "$action" in
    --estado) cmd_estado; return ;;
    --activar) cmd_activar; return ;;
    --desactivar) cmd_desactivar; return ;;
    --revisar|--reintentar) ;;
    -h|--help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; return 0 ;;
    *) echo "Opcion desconocida: $action (usa --help)" >&2; return 2 ;;
  esac
  # Una sola a la vez (el temporizador y una persona pueden coincidir).
  exec 9>/run/shinji-soc-agent-update.lock
  flock -n 9 || { log "Ya hay una actualizacion en curso"; return 0; }
  # Desde el temporizador (systemd define INVOCATION_ID) y desactivada: nada.
  if [ "$action" = "--revisar" ] && [ -n "${INVOCATION_ID:-}" ] && ! auto_enabled; then
    log "Actualizacion automatica desactivada"; return 0
  fi
  cmd_revisar "$([ "$action" = "--reintentar" ] && echo 1 || echo 0)"
}

# Todo esta en funciones y termina con exit: el instalador reemplaza este
# archivo mientras corre, y bash ya leyo todo lo que va a ejecutar.
main "$@"; exit $?
