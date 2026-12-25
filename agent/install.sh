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
mkdir -p "$(dirname "$INSTALL_DIR/commands.py")"
cat > "$INSTALL_DIR/commands.py" <<'SHINJISOC_EMBED_1_EOF'
"""Ejecuta comandos aprobados por el administrador desde el panel
(bloquear IP via fail2ban, terminar un proceso, dar acceso de lectura a
un log bloqueado, cambiar el modo del WAF) usando los permisos acotados definidos en
sudoers/shinji-soc-agent. El agente en si corre sin privilegios; solo
esas acciones puntuales usan sudo.
"""

import asyncio
import logging
import os
import subprocess

import httpx

import discovery
import inventory

logger = logging.getLogger("commands")

AGENT_DIR = os.path.dirname(os.path.abspath(__file__))
WAF_COMMAND = "/usr/local/sbin/shinji-soc-waf"
WAF_MODES = ("deteccion", "bloqueo")
# Despues de estas acciones se reenvia el informe del sistema, para que el
# panel muestre el cambio en segundos y no al dia siguiente.
REFRESH_REPORT_ACTIONS = {"grant_log_access", "waf_mode"}


def _run(args: list[str]) -> tuple[bool, str]:
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=30)
        output = (result.stdout + result.stderr).strip()[:2000]
        return result.returncode == 0, output
    except Exception as exc:
        return False, str(exc)[:2000]


def execute(command: dict, fail2ban_jail: str) -> tuple[bool, str]:
    action = command["action"]
    payload = command.get("payload") or {}

    if action == "block_ip":
        return _run(["sudo", "/usr/bin/fail2ban-client", "set", fail2ban_jail, "banip", payload["ip"]])

    if action == "unblock_ip":
        return _run(["sudo", "/usr/bin/fail2ban-client", "set", fail2ban_jail, "unbanip", payload["ip"]])

    if action == "kill_process":
        expected = (payload.get("cmdline") or "")[:80]
        return _run(["sudo", f"{AGENT_DIR}/kill_process.sh", str(payload["pid"]), expected])

    if action == "grant_log_access":
        return _run(["sudo", f"{AGENT_DIR}/grant_log_access.sh", payload["path"]])

    if action == "waf_mode":
        mode = payload.get("mode")
        if mode not in WAF_MODES:
            return False, f"modo de WAF desconocido: {mode!r}"
        if not os.path.exists(WAF_COMMAND):
            return False, "el WAF no esta instalado en este host (falta shinji-soc-waf)"
        # sudo -n: sin la linea de sudoers (agente instalado antes de esta
        # version) falla al instante en vez de quedarse pidiendo contrasena.
        ok, output = _run(["sudo", "-n", WAF_COMMAND, "modo", mode])
        if not ok and "password" in output.lower():
            output = "el agente no tiene permiso para cambiar el modo del WAF: reinstala el agente. " + output
        return ok, output[:2000]

    return False, f"accion desconocida: {action}"


async def poll_and_execute(client: httpx.AsyncClient, base_url: str, headers: dict, fail2ban_jail: str) -> None:
    resp = await client.get(f"{base_url}/api/v1/commands/pending", headers=headers)
    resp.raise_for_status()
    commands = resp.json()

    refresh_report = False
    for command in commands:
        if command["action"] == "send_inventory":
            # "Escanear ahora" del panel: el servidor escanea apenas recibe
            # el inventario, con las versiones de este momento (despues de
            # un apt upgrade, por ejemplo), no las del ultimo envio diario.
            try:
                count = await inventory.send(client, base_url, headers)
                ok, output = True, f"inventario enviado: {count} paquetes"
            except Exception as exc:
                ok, output = False, f"fallo enviando inventario: {exc}"[:2000]
        else:
            ok, output = execute(command, fail2ban_jail)
        logger.info("Comando %s (%s): %s -> %s", command["id"], command["action"], ok, output)
        await client.post(
            f"{base_url}/api/v1/commands/{command['id']}/result",
            headers=headers,
            json={"status": "done" if ok else "failed", "result": output},
        )
        if command["action"] in REFRESH_REPORT_ACTIONS and ok:
            refresh_report = True

    if refresh_report:
        # Releer el sistema ahora, no esperar al proximo ciclo diario de
        # discovery: el admin acaba de cambiar algo para verlo reflejado.
        try:
            report = await asyncio.to_thread(discovery.full_report)
            resp = await client.post(f"{base_url}/api/v1/system-report/ingest", json=report, headers=headers)
            resp.raise_for_status()
            logger.info("Informe de sistema reenviado tras un comando del panel")
        except Exception:
            logger.exception("Fallo reenviando el informe de sistema tras un comando del panel")
SHINJISOC_EMBED_1_EOF

mkdir -p "$(dirname "$INSTALL_DIR/conn_watch.py")"
cat > "$INSTALL_DIR/conn_watch.py" <<'SHINJISOC_EMBED_2_EOF'
"""Conexiones activas del host, sin capturar paquetes.

Lee /proc/net/{tcp,tcp6,udp,udp6} (legibles por cualquier usuario: traen
direcciones, estado y el UID dueno de cada socket) y, para saber que
proceso abrio cada conexion, `ss -tunapH` via sudo (sudoers acotado a ese
comando exacto: solo lee). Sin sudo, todo funciona igual salvo el nombre
del proceso.

Manda al servidor:
- los puertos en escucha (lista completa, cuando cambia o cada 6 horas);
- las conexiones TCP salientes nuevas a IPs publicas.
El servidor decide que es sospechoso (services/conn_watch.py).

A diferencia de tcpdump, esto dice que proceso y que cuenta abrio cada
conexion; con HTTPS, tcpdump tampoco veria el contenido.
"""

import ipaddress
import os
import re
import subprocess
import time

import proc_context

try:
    import pwd
except ImportError:  # Windows (tests): sin nombres de usuario
    pwd = None

PROC_NET = "/proc/net"
SS_COMMAND = ["sudo", "-n", "/usr/bin/ss", "-tunapH"]
TCP_LISTEN, TCP_ESTABLISHED, UDP_UNCONNECTED = "0A", "01", "07"
# Puertos UDP efimeros (ip_local_port_range por defecto: 32768-60999): los
# abren los clientes (DNS, NTP) y cambian todo el tiempo; no son servicios.
UDP_EPHEMERAL_MIN = 32768
NOLOGIN_SHELLS = {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", ""}
SYSTEM_UID_MAX = 999
EXCLUDED_USERS = {"root", "shinji-soc"}
LISTENERS_RESEND_SECONDS = 6 * 3600
OUTBOUND_MEMORY_SECONDS = 3600

_USERS_RE = re.compile(r'\("([^"]+)",pid=(\d+)')


def _hex_ip(text: str) -> str:
    """Direccion de /proc/net: IPv4 son 4 bytes en orden de la maquina
    (little-endian); IPv6, cuatro palabras de 4 bytes, cada una igual."""
    raw = bytes.fromhex(text)
    if len(raw) == 4:
        ip = ipaddress.ip_address(raw[::-1])
    else:
        ip = ipaddress.ip_address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
    return str(ip)


def parse_proc_net(text: str, proto: str) -> list[dict]:
    sockets = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        try:
            local_ip, local_port = fields[1].split(":")
            remote_ip, remote_port = fields[2].split(":")
            sockets.append({
                "proto": proto,
                "local_ip": _hex_ip(local_ip), "local_port": int(local_port, 16),
                "remote_ip": _hex_ip(remote_ip), "remote_port": int(remote_port, 16),
                "state": fields[3], "uid": int(fields[7]),
            })
        except (ValueError, IndexError):
            continue
    return sockets


def _split_addr(text: str) -> tuple[str, str]:
    host, _, port = text.rpartition(":")
    host = host.strip("[]").split("%")[0]
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        host = str(ip)
    except ValueError:
        pass  # "*" en las direcciones remotas de los que escuchan
    return host, port


def parse_ss(text: str) -> dict:
    """{(proto, ip_local, puerto_local, ip_remota, puerto_remoto): (proceso, pid)}"""
    owners = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 6:
            continue
        match = _USERS_RE.search(line)
        if not match:
            continue
        local_ip, local_port = _split_addr(fields[4])
        remote_ip, remote_port = _split_addr(fields[5])
        owners[(fields[0], local_ip, local_port, remote_ip, remote_port)] = (match.group(1), int(match.group(2)))
    return owners


def _read(path: str) -> str:
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _ss_owners() -> dict:
    try:
        out = subprocess.run(SS_COMMAND, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return parse_ss(out.stdout) if out.returncode == 0 else {}


def _cmdline(pid: int | None) -> str | None:
    if not pid:
        return None
    raw = _read(f"/proc/{pid}/cmdline")
    return raw.replace("\0", " ").strip()[:1000] or None


_user_cache: dict[int, tuple[str | None, bool]] = {}


def _user(uid: int) -> tuple[str | None, bool]:
    """(nombre, es_cuenta_de_servicio) con la misma regla que discovery.py."""
    if uid not in _user_cache:
        name, service = None, False
        if pwd is not None:
            try:
                entry = pwd.getpwuid(uid)
                name = entry.pw_name
                service = name not in EXCLUDED_USERS and (entry.pw_shell in NOLOGIN_SHELLS or uid < SYSTEM_UID_MAX)
            except KeyError:
                pass
        _user_cache[uid] = (name, service)
    return _user_cache[uid]


_contexts = proc_context.Cache()


def snapshot(proc_net: str = PROC_NET, owners: dict | None = None,
             contexts: proc_context.Cache | None = None) -> tuple[list[dict], list[dict]]:
    """(puertos en escucha, conexiones TCP salientes a IPs publicas). Cada
    uno lleva el contexto del proceso (quien lo lanzo: proc_context.py)."""
    contexts = _contexts if contexts is None else contexts
    sockets = []
    for name, proto in (("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")):
        sockets += parse_proc_net(_read(os.path.join(proc_net, name)), proto)
    if owners is None:
        owners = _ss_owners()

    # Los que escuchan aparecen en ss con el remoto "0.0.0.0:*", "[::]:*" o
    # "*:*": se buscan solo por protocolo, direccion y puerto local.
    listen_owners = {(k[0], k[1], k[2]): v for k, v in owners.items() if k[4] == "*"}

    def owner(s: dict, listening: bool) -> tuple[str | None, int | None]:
        port = str(s["local_port"])
        if listening:
            for local_ip in (s["local_ip"], "*", "0.0.0.0", "::"):
                hit = listen_owners.get((s["proto"], local_ip, port))
                if hit:
                    return hit
            return None, None
        return owners.get((s["proto"], s["local_ip"], port, s["remote_ip"], str(s["remote_port"])), (None, None))

    listeners, outbound = [], []
    listening_tcp_ports = {s["local_port"] for s in sockets if s["proto"] == "tcp" and s["state"] == TCP_LISTEN}
    for s in sockets:
        is_listener = (s["proto"] == "tcp" and s["state"] == TCP_LISTEN) or (
            s["proto"] == "udp" and s["state"] == UDP_UNCONNECTED and s["local_port"] < UDP_EPHEMERAL_MIN)
        if is_listener:
            user, _ = _user(s["uid"])
            process, pid = owner(s, True)
            listeners.append({"proto": s["proto"], "address": s["local_ip"], "port": s["local_port"],
                              "user": user, "process": process, "pid": pid, "cmdline": _cmdline(pid),
                              "context": contexts.get(pid)})
            continue
        if s["proto"] != "tcp" or s["state"] != TCP_ESTABLISHED or s["local_port"] in listening_tcp_ports:
            continue  # solo salientes: las que llegan a un puerto propio en escucha son entrantes
        try:
            if not ipaddress.ip_address(s["remote_ip"]).is_global:
                continue
        except ValueError:
            continue
        user, service = _user(s["uid"])
        process, pid = owner(s, False)
        outbound.append({"proto": "tcp", "local_port": s["local_port"], "remote_ip": s["remote_ip"],
                         "remote_port": s["remote_port"], "user": user, "service_account": service,
                         "process": process, "pid": pid, "cmdline": _cmdline(pid),
                         "context": contexts.get(pid)})
    return listeners, outbound


class Tracker:
    """Decide que mandar en cada vuelta: los puertos en escucha si cambiaron
    (o cada 6 h), y solo las conexiones salientes no vistas en la ultima hora."""

    def __init__(self) -> None:
        self._listeners_key: frozenset | None = None
        self._listeners_sent_at = 0.0
        self._seen: dict[tuple, float] = {}

    def payload(self, listeners: list[dict], outbound: list[dict], now: float | None = None) -> dict | None:
        now = time.time() if now is None else now
        body: dict = {"listeners": None, "outbound": []}
        key = frozenset((item["proto"], item["port"]) for item in listeners)
        if key != self._listeners_key or now - self._listeners_sent_at > LISTENERS_RESEND_SECONDS:
            body["listeners"] = listeners
            self._listeners_key, self._listeners_sent_at = key, now
        self._seen = {k: t for k, t in self._seen.items() if now - t < OUTBOUND_MEMORY_SECONDS}
        for conn in outbound:
            k = (conn["user"], conn["remote_ip"], conn["remote_port"], conn["process"])
            if k not in self._seen:
                self._seen[k] = now
                body["outbound"].append(conn)
        if body["listeners"] is None and not body["outbound"]:
            return None
        return body
SHINJISOC_EMBED_2_EOF

mkdir -p "$(dirname "$INSTALL_DIR/config.py")"
cat > "$INSTALL_DIR/config.py" <<'SHINJISOC_EMBED_3_EOF'
import os
import sys

import yaml

CONFIG_PATH = os.environ.get(
    "SHINJI_SOC_CONFIG", os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.yaml")
)

_DEFAULTS = {
    "server_url": "http://localhost:8000",
    "api_key": "",
    "metrics_interval_seconds": 15,
    "log_paths": [],
    "process_watch": {"interval_seconds": 10, "service_users": []},
    "command_poll_interval_seconds": 10,
    "fail2ban_jail": "shinjisoc",
    "inventory_interval_seconds": 86400,
    "discovery_interval_seconds": 86400,
    "connections": {"enabled": True, "interval_seconds": 60},
}


def load() -> dict:
    config = dict(_DEFAULTS)

    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
            config.update(yaml.safe_load(fh) or {})

    config["server_url"] = os.environ.get("SHINJI_SOC_SERVER_URL", config["server_url"])
    config["api_key"] = os.environ.get("SHINJI_SOC_API_KEY", config["api_key"])

    if not config["api_key"]:
        print("Falta api_key. Define config.yaml o SHINJI_SOC_API_KEY.", file=sys.stderr)
        sys.exit(1)

    return config
SHINJISOC_EMBED_3_EOF

mkdir -p "$(dirname "$INSTALL_DIR/discovery.py")"
cat > "$INSTALL_DIR/discovery.py" <<'SHINJISOC_EMBED_4_EOF'
"""Descubrimiento del sistema: que es este host, que corre, que puertos
tiene abiertos, y que logs/cuentas de servicio tiene sentido vigilar en
*este* host en particular -- en vez de depender de que el admin edite
log_paths/service_users a mano en config.yaml para cada maquina.

Corre sin privilegios (igual que el resto del agente): usa /etc/os-release,
psutil (que ya se usa sin root en process_watch.py) y chequeos de archivos
conocidos. Si algo no se puede determinar, se devuelve vacio/None en vez de
fallar -- el resto del agente ya esta hecho para degradar con gracia.
"""

import json
import logging
import os
import platform
import pwd
import re

import psutil

import log_tailer
import waf_watch

logger = logging.getLogger("discovery")

# proceso -> etiqueta legible. Basta con que el nombre del binario
# contenga la clave (ej. "mysqld" matchea aunque el binario real sea
# /usr/sbin/mysqld).
KNOWN_SERVICE_PROCESSES = {
    "nginx": "nginx",
    "apache2": "apache",
    "httpd": "apache",
    "postgres": "postgresql",
    "mysqld": "mysql",
    "mariadbd": "mysql",
    "redis-server": "redis",
    "mongod": "mongodb",
    "dockerd": "docker",
    "sshd": "ssh",
}

# servidor web detectado por binario -> donde busca su log de acceso
# formato "combined". Si el admin ya definio log_paths a mano, estos
# valores autodetectados ni se usan (ver main.py).
WEB_SERVER_LOG_CANDIDATES = {
    "nginx": ["/var/log/nginx/access.log"],
    "apache2": ["/var/log/apache2/access.log"],
    "httpd": ["/var/log/httpd/access_log"],
}

# Cuentas que NO se vigilan aunque cumplan "cuenta de sistema con proceso
# activo": el usuario del propio agente (para no terminar vigilandose a
# si mismo -- cada comando aprobado se ejecuta via "sudo ...", que es
# justo el patron que busca process_watch.py) y root (root ejecutando lo
# que sea no es una anomalia, es el superusuario).
WATCH_EXCLUDED_USERS = {"root", "shinji-soc"}
NOLOGIN_SHELLS = {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", ""}
SYSTEM_UID_MAX = 999  # convencion Debian/Ubuntu: UIDs de cuentas de sistema son < 1000

# Busqueda de logs mas alla de nginx/apache: cualquier archivo cuyo
# nombre tenga ".log"/".logs", o que viva dentro de una carpeta llamada
# justo "log"/"logs", buscando solo en las rutas donde de verdad suele
# haber logs de aplicaciones (nunca toda la raiz "/": ahi estan /proc,
# /sys y montajes que no tiene sentido recorrer y pueden ser enormes).
LOG_SCAN_ROOTS = ("/var/log", "/opt", "/srv", "/home", "/root")
LOG_FILENAME_MARKERS = (".log", ".logs")
LOG_DIRNAME_MARKER = "log"  # substring, no igualdad exacta: cubre "logs", "AMP_Logs", "mylogs", etc.
# 10, no 6: algunas apps (ej. AMP, que guarda todo bajo un directorio oculto
# tipo .ampdata/instances/<id>/<juego>/<carpeta-del-juego>/logs/...) anidan
# bastante.
LOG_SCAN_MAX_DEPTH = 10
# Medido en un servidor real (Proxmox + AMP con varias instancias de
# juego + Podman): /home solo tenia 112.381 carpetas, con contenido de
# verdad (instalaciones completas de juegos) ademas de lo que ya se filtra
# de Podman. os.walk mide ~49.000 carpetas/seg en este tipo de arbol, asi
# que hasta ese numero real se recorre en un par de segundos -- costo
# unico al arrancar el agente (o 1 vez al dia), nunca en un loop caliente.
# Por raiz, no total: si se dividiera un total entre las 5 rutas, una
# sola con mucho contenido real (como paso con /home) se quedaria corta.
# Peor caso si las 5 fueran igual de grandes: 5 x 200.000 ~ 20s a la
# velocidad medida arriba -- aceptable para algo que corre 1 vez al dia.
LOG_SCAN_MAX_DIRS_PER_ROOT = 200_000
# Candidatos, antes de revisar su contenido. Era 100 y se llenaba con logs
# comprimidos, rotados y del sistema: en un /var/log normal quedaban afuera
# los logs de acceso que si sirven (comprobado en un Debian de prueba).
LOG_SCAN_MAX_RESULTS = 1000
# Nunca son logs de texto que crezcan: comprimidos, rotados, binarios.
NOT_TEXT_LOG_SUFFIXES = (".gz", ".xz", ".bz2", ".zst", ".zip", ".lz4", ".7z", ".tar", ".journal", ".journal~")
BINARY_LOG_NAMES = {"wtmp", "btmp", "utmp", "lastlog", "faillog"}
_ROTATED_RE = re.compile(r"\.\d+$|[-_.]\d{8}$")  # access.log.1, syslog-20261120
# Carpetas de servidores web: un log ahi (o con "access" en el nombre) se
# vigila aunque todavia este vacio o no se pueda leer.
WEB_LOG_DIR_NAMES = {"nginx", "apache2", "apache", "httpd", "caddy", "traefik", "lighttpd", "haproxy"}
# Para decidir si un archivo es un log de acceso web se revisan sus ultimas
# lineas: basta una en formato combined.
CLASSIFY_TAIL_BYTES = 64 * 1024
CLASSIFY_MAX_LINES = 200
# Carpetas que nunca tiene sentido recorrer buscando logs de aplicacion:
# son potencialmente enormes y lo unico que van a aportar es ruido
# repetido. El caso real que motivo esto: el storage de imagenes de
# podman/docker bajo .local/share/containers/storage/overlay/<hash>/diff
# duplica un filesystem *completo* (con su propio /var/log adentro) por
# cada capa de cada imagen bajada -- en un host con varias imagenes esto
# son miles de carpetas, y alcanzaban a agotar el presupuesto de arriba
# antes de llegar siquiera a los logs reales de la app (visto en un
# servidor real con AMP: nunca llegaba a .ampdata).
LOG_SCAN_SKIP_MARKERS = ("/containers/storage/", "/.cache/", "/node_modules/", "/.git/", "/__pycache__/")


def detect_os() -> dict:
    info = {}
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as fh:
            for line in fh:
                if "=" in line:
                    key, _, value = line.strip().partition("=")
                    info[key] = value.strip('"')
    except OSError:
        pass

    return {
        "os_name": info.get("PRETTY_NAME") or info.get("NAME"),
        "os_version_id": info.get("VERSION_ID"),
        "kernel": platform.release(),
    }


def detect_hardware() -> dict:
    hardware = {"cpu_count": None, "mem_total_mb": None, "disk_total_gb": None}
    try:
        hardware["cpu_count"] = psutil.cpu_count(logical=True)
    except Exception:
        logger.exception("No se pudo leer cpu_count")
    try:
        hardware["mem_total_mb"] = round(psutil.virtual_memory().total / (1024 * 1024), 1)
    except Exception:
        logger.exception("No se pudo leer memoria total")
    try:
        hardware["disk_total_gb"] = round(psutil.disk_usage("/").total / (1024 ** 3), 1)
    except Exception:
        logger.exception("No se pudo leer disco total")
    return hardware


def detect_running_services() -> list[str]:
    found: set[str] = set()
    try:
        for proc in psutil.process_iter(["name"]):
            name = (proc.info.get("name") or "").lower()
            for proc_name, label in KNOWN_SERVICE_PROCESSES.items():
                if proc_name in name:
                    found.add(label)
    except Exception:
        logger.exception("No se pudo listar procesos para detectar servicios")
    return sorted(found)


def detect_listening_ports() -> list[dict]:
    ports: list[dict] = []
    seen: set[int] = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status != psutil.CONN_LISTEN or not conn.laddr or conn.laddr.port in seen:
                continue
            seen.add(conn.laddr.port)
            process_name = None
            if conn.pid:
                try:
                    process_name = psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            ports.append({"port": conn.laddr.port, "process": process_name})
    except Exception:
        logger.exception("No se pudo leer puertos en escucha")
    return sorted(ports, key=lambda p: p["port"])


def _looks_like_log(filename: str) -> bool:
    lowered = filename.lower()
    return any(marker in lowered for marker in LOG_FILENAME_MARKERS)


def _is_rotated_or_binary(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name in BINARY_LOG_NAMES or name.endswith(NOT_TEXT_LOG_SUFFIXES) or bool(_ROTATED_RE.search(name))


def _looks_like_web_log(path: str) -> bool:
    name = os.path.basename(path).lower()
    parent = os.path.basename(os.path.dirname(path)).lower()
    return "access" in name or parent in WEB_LOG_DIR_NAMES


def classify_log(path: str) -> bool | None:
    """True si las ultimas lineas tienen formato combined (log de acceso
    web, lo unico que usa el IDS), False si no, None si esta vacio."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - CLASSIFY_TAIL_BYTES))
            chunk = fh.read()
    except OSError:
        return None
    if b"\x00" in chunk[:4096]:
        return False  # binario
    lines = [ln for ln in chunk.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    if not lines:
        return None
    return any(log_tailer.is_access_line(ln) for ln in lines[-CLASSIFY_MAX_LINES:])


def _should_skip_dir(dirpath: str) -> bool:
    normalized = dirpath.replace("\\", "/") + "/"
    return any(marker in normalized for marker in LOG_SCAN_SKIP_MARKERS)


def _prioritize_log_dirs(dirnames: list[str]) -> None:
    """Reordena in-place para que, si una carpeta tiene una subcarpeta que
    suena a logs junto con otras que no, se visite primero la que suena a
    logs. No alcanza para decidir entre dos carpetas genericas (ninguna
    tiene "log" en el nombre) -- para eso esta _should_skip_dir, que corta
    de raiz los arboles que se sabe de antemano que son ruido."""
    dirnames.sort(key=lambda d: 0 if LOG_DIRNAME_MARKER in d.lower() else 1)


def _scan_for_log_files() -> tuple[list[str], list[str]]:
    """Busqueda acotada (no toda la raiz, con tope de carpetas y resultados)
    de cualquier archivo que parezca un log, mas alla de los paths fijos de
    nginx/apache. Que un archivo aparezca aca no garantiza que sea un log
    de acceso HTTP util para el IDS -- el parser de logs ya ignora en
    silencio cualquier linea que no tenga el formato esperado, asi que el
    costo de vigilar uno que no sirve es nomas un poco de I/O, nunca un
    error. Se prioriza mostrar todo lo que puede ser relevante (lo pidio
    el usuario explicitamente) por sobre ser quirurgico.

    Devuelve (encontrados, carpetas_sin_permiso_de_entrar). Esto ultimo
    importa para apps que guardan todo bajo un directorio con permisos
    cerrados (ej. 0700, solo el dueno) -- tipicamente un directorio oculto
    como ".ampdata" en instalaciones de AMP. Si el agente no puede ni
    listar esa carpeta, lo de adentro queda invisible para el
    descubrimiento (no es que lo encuentre y no lo pueda leer: direc-
    tamente no lo ve), y eso hay que poder distinguirlo y mostrarlo.
    """
    found: set[str] = set()
    denied_dirs: set[str] = set()

    def _on_error(exc: OSError) -> None:
        if exc.filename:
            denied_dirs.add(exc.filename)

    for root in LOG_SCAN_ROOTS:
        if len(found) >= LOG_SCAN_MAX_RESULTS:
            break
        if not os.path.isdir(root):
            continue

        visited_in_root = 0
        base_depth = root.rstrip(os.sep).count(os.sep)
        try:
            walker = os.walk(root, onerror=_on_error)
            for dirpath, dirnames, filenames in walker:
                visited_in_root += 1
                depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth

                if visited_in_root >= LOG_SCAN_MAX_DIRS_PER_ROOT or len(found) >= LOG_SCAN_MAX_RESULTS:
                    dirnames[:] = []
                    break
                if _should_skip_dir(dirpath):
                    dirnames[:] = []
                    continue
                if depth >= LOG_SCAN_MAX_DEPTH:
                    dirnames[:] = []  # no seguir bajando en este subarbol
                _prioritize_log_dirs(dirnames)

                in_log_dir = LOG_DIRNAME_MARKER in os.path.basename(dirpath).lower()
                for filename in filenames:
                    if len(found) >= LOG_SCAN_MAX_RESULTS:
                        break
                    if not (_looks_like_log(filename) or in_log_dir):
                        continue
                    full_path = os.path.join(dirpath, filename)
                    if _is_rotated_or_binary(full_path):
                        continue
                    if os.path.isfile(full_path) and not os.path.islink(full_path):
                        found.add(full_path)
        except Exception:
            logger.exception("Fallo buscando logs en %s", root)

    return sorted(found), sorted(denied_dirs)


def detect_log_paths() -> dict:
    candidates: set[str] = set()
    for paths in WEB_SERVER_LOG_CANDIDATES.values():
        for path in paths:
            if os.path.exists(path):
                candidates.add(path)

    scanned, denied_dirs = _scan_for_log_files()
    candidates.update(scanned)

    fixed = {p for paths in WEB_SERVER_LOG_CANDIDATES.values() for p in paths}
    # Encontrar un archivo (listar la carpeta que lo contiene) y poder leer
    # su contenido son dos permisos distintos en Linux -- hay que chequear
    # los dos para no vigilar a ciegas algo que el agente no va a poder
    # abrir nunca.
    readable = sorted(p for p in candidates if os.access(p, os.R_OK))
    unreadable = sorted(candidates - set(readable))

    # Solo se vigilan los logs de acceso web: el IDS descarta cualquier otra
    # linea, asi que leer logs de juegos o del sistema era trabajo perdido
    # (y el informe los mostraba como "vigilados"). Un log vacio se vigila
    # si por nombre o carpeta parece de un servidor web.
    access, other = [], []
    for path in readable:
        kind = classify_log(path)
        if kind or (kind is None and (path in fixed or _looks_like_web_log(path))):
            access.append(path)
        else:
            other.append(path)
    # Sin permiso no se puede revisar el contenido: se ofrece "Dar acceso"
    # solo a los que parecen de un servidor web.
    unreadable_web = [p for p in unreadable if p in fixed or _looks_like_web_log(p)]

    return {"readable": access, "other": other, "unreadable": unreadable_web, "denied_dirs": denied_dirs}


def _is_system_account(entry: pwd.struct_passwd) -> bool:
    if entry.pw_name in WATCH_EXCLUDED_USERS:
        return False
    return entry.pw_shell in NOLOGIN_SHELLS or entry.pw_uid < SYSTEM_UID_MAX


def detect_service_accounts() -> list[str]:
    """Cualquier cuenta de sistema (no de login humano, por shell o por
    rango de UID -- convencion estandar de Debian/Ubuntu) que tenga un
    proceso activo en este momento, no solo una lista fija conocida. Que
    tenga un proceso corriendo ahora es lo que evita vigilar las decenas
    de cuentas de sistema que Debian crea pero nunca usa."""
    running_users: set[str] = set()
    try:
        for proc in psutil.process_iter(["username"]):
            username = proc.info.get("username")
            if username:
                running_users.add(username)
    except Exception:
        logger.exception("No se pudo listar procesos para detectar cuentas de servicio")

    system_accounts: set[str] = set()
    try:
        for entry in pwd.getpwall():
            if _is_system_account(entry):
                system_accounts.add(entry.pw_name)
    except Exception:
        logger.exception("No se pudo leer /etc/passwd para detectar cuentas de sistema")

    return sorted(running_users & system_accounts)


UPDATE_STATE_DIR = "/var/lib/shinji-soc-agent-update"


def detect_agent_version() -> dict:
    """Version instalada (hash del instalador) y ultima revision de la
    actualizacion automatica (los escribe shinji-soc-agent-update)."""
    info: dict = {}
    try:
        with open(os.path.join(UPDATE_STATE_DIR, "installed.sha256"), encoding="utf-8") as fh:
            value = fh.read().strip()
        if len(value) == 64 and all(c in "0123456789abcdef" for c in value):
            info["agent_version"] = value[:12]
    except OSError:
        pass
    try:
        with open(os.path.join(UPDATE_STATE_DIR, "status.json"), encoding="utf-8") as fh:
            status = json.load(fh)
        if isinstance(status, dict):
            info["agent_update"] = {
                "auto": bool(status.get("auto")),
                "last_check": str(status.get("last_check") or "")[:40] or None,
                "result": str(status.get("result") or "")[:20] or None,
                "message": str(status.get("message") or "")[:300] or None,
            }
    except (OSError, ValueError):
        pass
    if "agent_version" in info and "agent_update" not in info:
        # Recien instalado: todavia no hubo una revision.
        info["agent_update"] = {"auto": os.path.exists("/etc/systemd/system/timers.target.wants/shinji-soc-agent-update.timer"),
                                "last_check": None, "result": None, "message": None}
    return info


def full_report() -> dict:
    report = {**detect_os(), **detect_hardware(), **detect_agent_version()}
    report["services"] = detect_running_services()
    report["listening_ports"] = detect_listening_ports()
    log_info = detect_log_paths()
    report["log_paths"] = log_info["readable"]
    report["other_log_paths"] = log_info["other"][:200]
    report["other_log_paths_total"] = len(log_info["other"])
    # WAF opcional (waf.sh): modo y sitios, para mostrarlos en el panel.
    waf_mode = waf_watch.mode()
    if waf_mode:
        report["waf_mode"] = waf_mode
        report["waf_sites"] = waf_watch.sites()
    report["unreadable_log_paths"] = log_info["unreadable"]
    report["denied_log_dirs"] = log_info["denied_dirs"]
    report["service_accounts"] = detect_service_accounts()
    import auth_watch  # aca para no cargar subprocess de journal al importar discovery

    report["auth_log_source"] = auth_watch.detect_source()
    return report
SHINJISOC_EMBED_4_EOF

mkdir -p "$(dirname "$INSTALL_DIR/inventory.py")"
cat > "$INSTALL_DIR/inventory.py" <<'SHINJISOC_EMBED_5_EOF'
"""Inventario de paquetes instalados (dpkg), para que el servidor pueda
cruzarlo contra OSV.dev y detectar software con vulnerabilidades
conocidas. Solo funciona en sistemas basados en Debian/Ubuntu (como el
resto de este agente: fail2ban, apt, etc.).
"""

import logging
import subprocess

import httpx

logger = logging.getLogger("inventory")


# ${source:Package}/${source:Version}: OSV indexa los avisos de Debian por
# paquete FUENTE. Consultando el binario, libssl3t64 devolvia 0 avisos y su
# fuente openssl 294 (medido); libc6 (fuente glibc) tampoco se revisaba.
# La version fuente tampoco es la del binario: bash 5.2.37-2+b10 viene del
# fuente 5.2.37-2, y bsdutils 1:2.41.5-... de util-linux 2.41.5-... (sin epoca).
DPKG_FORMAT = "${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n"


def collect() -> list[dict]:
    try:
        result = subprocess.run(
            ["dpkg-query", "-W", f"-f={DPKG_FORMAT}"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        logger.warning("dpkg-query no disponible; este host no parece ser Debian/Ubuntu, salteando inventario")
        return []

    # dict por nombre: con multiarch (amd64 + i386) dpkg lista el mismo
    # paquete una vez por arquitectura.
    packages: dict[str, dict] = {}
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 5:
            continue
        status, name, version, source_name, source_version = (p.strip() for p in parts)
        # "ii" = instalado. Los "rc" (desinstalados con config residual)
        # no tienen el binario y darian falsos positivos de CVE.
        if status != "ii":
            continue
        packages[name] = {
            "name": name,
            "version": version,
            "source_name": source_name or name,
            "source_version": source_version or version,
        }

    return list(packages.values())


def debian_release() -> str | None:
    """VERSION_ID de /etc/os-release (ej. "11" para bullseye, "12" para
    bookworm). Necesario para consultar OSV.dev con el ecosistema
    correcto (Debian:11, Debian:12, ...), no solo "Debian" a secas."""
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VERSION_ID="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return None


async def send(client: httpx.AsyncClient, base_url: str, headers: dict) -> int:
    """Junta y manda el inventario. Devuelve cuantos paquetes mando (0 si
    no es un sistema con dpkg). Lanza excepcion si el servidor falla."""
    packages = collect()
    if not packages:
        return 0
    payload = {"packages": packages, "debian_release": debian_release()}
    resp = await client.post(f"{base_url}/api/v1/inventory/ingest", json=payload, headers=headers)
    resp.raise_for_status()
    return len(packages)
SHINJISOC_EMBED_5_EOF

mkdir -p "$(dirname "$INSTALL_DIR/auth_watch.py")"
cat > "$INSTALL_DIR/auth_watch.py" <<'SHINJISOC_EMBED_6_EOF'
"""Intentos de inicio de sesion por SSH y en la interfaz web de Proxmox.

Fuente: el journal de systemd (journalctl). Proxmox VE 8 en adelante no
instala rsyslog, asi que no hay /var/log/auth.log
(https://pve.proxmox.com/wiki/Fail2ban). En hosts con rsyslog se usa
/var/log/auth.log. El usuario del agente esta en el grupo "adm", que puede
leer el journal del sistema.

Se parsea aca y al servidor solo va lo necesario (cuando, servicio,
resultado, usuario, IP): las lineas de log completas no salen del host.

Formatos (OpenSSH auth.c):
  "Failed password for [invalid user ]USER from IP port N ssh2"
  "Accepted publickey for USER from IP port N ssh2: ..."
  "Invalid user USER from IP port N"
("maximum authentication attempts exceeded" no se cuenta: sshd ya registra
un "Failed ..." por cada intento y se contaria dos veces.)
Proxmox (pvedaemon): "authentication failure; rhost=IP user=USER msg=..."

Eventos del sistema (van aparte, a /api/v1/system-events/ingest), con los
formatos tal como salen en Debian 13 y Ubuntu 24.04:
  sudo:     "alumno : 3 incorrect password attempts ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true"
            "intruso : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true"
  su:       "FAILED SU (to root) alumno on pts/0"
  useradd:  "new user: name=alumno, UID=1000, GID=1000, home=/home/alumno, shell=/bin/bash, from=none"
  usermod/useradd -G: "add 'alumno' to group 'sudo'"
  gpasswd:  "user alumno added by root to group sudo"
  systemd:  "nginx.service: Failed with result 'exit-code'." (solo del journal, de PID 1)
"""

import json
import logging
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone

logger = logging.getLogger("auth_watch")

STATE_PATH = os.environ.get(
    "SHINJI_SOC_AUTH_STATE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "auth_state.json")
)
AUTH_LOG = "/var/log/auth.log"
MAX_ENTRIES_PER_POLL = 5000

# sshd y, desde OpenSSH 9.8 (Debian 13), sshd-session para cada conexion;
# pvedaemon para el login de la interfaz web de Proxmox. Con "+" journalctl
# combina los grupos con OR.
JOURNAL_MATCHES = [
    "_SYSTEMD_UNIT=ssh.service", "+", "_SYSTEMD_UNIT=sshd.service", "+",
    "SYSLOG_IDENTIFIER=sshd", "+", "SYSLOG_IDENTIFIER=sshd-session", "+",
    "_SYSTEMD_UNIT=pvedaemon.service", "+",
    "SYSLOG_IDENTIFIER=sudo", "+", "SYSLOG_IDENTIFIER=su", "+", "SYSLOG_IDENTIFIER=useradd", "+",
    "SYSLOG_IDENTIFIER=usermod", "+", "SYSLOG_IDENTIFIER=gpasswd", "+",
    "SYSLOG_IDENTIFIER=systemd", "_PID=1",
]

_SSH_RESULT = re.compile(r"\b(?P<result>Accepted|Failed) (?P<method>\S+) for (?:invalid user )?(?P<user>\S*) from (?P<ip>\S+) port \d+")
_SSH_INVALID = re.compile(r"\bInvalid user (?P<user>\S*) from (?P<ip>\S+) port \d+")
_PVE_FAILURE = re.compile(r"\bauthentication failure; rhost=(?P<ip>\S+) user=(?P<user>\S+) msg=")


_SUDO_FAIL = re.compile(r"(?P<user>\S+) : (?P<reason>\d+ incorrect password attempts?|user NOT in sudoers"
                        r"|user NOT authorized on host|command not allowed)\b")
_SUDO_TARGET = re.compile(r"\bUSER=(?P<target>\S+)")
_SUDO_COMMAND = re.compile(r"\bCOMMAND=(?P<command>.*)$")
_SU_FAIL = re.compile(r"\bFAILED SU \(to (?P<target>\S+)\) (?P<user>\S+) on ")
_NEW_USER = re.compile(r"\bnew user: name=(?P<user>[^,\s]+), UID=(?P<uid>\d+)(?:.*?shell=(?P<shell>[^,\s]+))?")
_ADD_GROUP = re.compile(r"\badd '(?P<user>[^']+)' to group '(?P<group>[^']+)'")
_GPASSWD_ADD = re.compile(r"\buser (?P<user>\S+) added by (?P<by>\S+) to group (?P<group>\S+)")
_UNIT_FAILED = re.compile(r"(?:^|: )(?:(?P<unit>[\w@.:-]+\.\w+): )?Failed with result '(?P<result>[^']+)'")


def parse_system(message: str, ts: datetime, unit: str | None = None) -> dict | None:
    """Evento del sistema (sudo, su, cuentas, grupos, servicios) o None."""
    base = {"ts": ts.isoformat()}
    if m := _SUDO_FAIL.search(message):
        target = _SUDO_TARGET.search(message)
        command = _SUDO_COMMAND.search(message)
        return {**base, "kind": "sudo_failure", "user": m["user"][:64],
                "target": target["target"][:64] if target else None,
                "detail": (m["reason"] + (f"; comando {command['command'].strip()}" if command else ""))[:300]}
    if m := _SU_FAIL.search(message):
        return {**base, "kind": "su_failure", "user": m["user"][:64], "target": m["target"][:64], "detail": None}
    if m := _NEW_USER.search(message):
        return {**base, "kind": "user_created", "user": m["user"][:64], "target": None,
                "detail": f"UID {m['uid']}" + (f", shell {m['shell']}" if m["shell"] else "")}
    if m := _ADD_GROUP.search(message):
        return {**base, "kind": "group_added", "user": m["user"][:64], "target": m["group"][:64], "detail": None}
    if m := _GPASSWD_ADD.search(message):
        return {**base, "kind": "group_added", "user": m["user"][:64], "target": m["group"][:64],
                "detail": f"agregado por {m['by']}"[:300]}
    if m := _UNIT_FAILED.search(message):
        name = m["unit"] or unit
        if name:
            return {**base, "kind": "service_failed", "user": None, "target": name[:128], "detail": m["result"][:300]}
    return None


def _clean_ip(ip: str) -> str:
    # pvedaemon escucha en IPv6 y loguea las IPv4 como ::ffff:1.2.3.4
    return ip[7:] if ip.lower().startswith("::ffff:") else ip


def parse_message(message: str, ts: datetime) -> dict | None:
    base = {"ts": ts.isoformat()}
    if m := _PVE_FAILURE.search(message):
        return {**base, "service": "pve", "outcome": "failed", "user": m["user"][:64], "ip": _clean_ip(m["ip"]), "method": "password"}
    if m := _SSH_RESULT.search(message):
        outcome = "accepted" if m["result"] == "Accepted" else "failed"
        return {**base, "service": "ssh", "outcome": outcome, "user": m["user"][:64], "ip": _clean_ip(m["ip"]), "method": m["method"][:32]}
    if m := _SSH_INVALID.search(message):
        return {**base, "service": "ssh", "outcome": "invalid_user", "user": m["user"][:64], "ip": _clean_ip(m["ip"]), "method": ""}
    return None


def _load_state() -> dict:
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _save_state(state: dict) -> None:
    with open(STATE_PATH, "w", encoding="utf-8") as fh:
        json.dump(state, fh)


def detect_source() -> str | None:
    """"journal", la ruta de auth.log, o None si no hay de donde leer."""
    if shutil.which("journalctl"):
        try:
            r = subprocess.run(["journalctl", "-n", "1", "-q", "--no-pager", "_SYSTEMD_UNIT=systemd-journald.service"],
                               capture_output=True, text=True, timeout=15)
            # Sin permiso journalctl no falla: avisa que solo se ven los mensajes del propio usuario.
            denied = "insufficient permissions" in r.stderr or "not seeing messages" in r.stderr
            if r.returncode == 0 and not denied:
                return "journal"
        except (OSError, subprocess.TimeoutExpired):
            pass
    if os.access(AUTH_LOG, os.R_OK):
        return AUTH_LOG
    return None


def _message_text(value) -> str:
    # journalctl -o json manda MESSAGE como lista de bytes si no es UTF-8 valido.
    if isinstance(value, list):
        return bytes(v for v in value if isinstance(v, int)).decode("utf-8", "replace")
    return str(value or "")


def _read_journal(state: dict) -> list[dict]:
    args = ["journalctl", "-o", "json", "--no-pager", "-q"]
    cursor = state.get("journal_cursor")
    if cursor:
        args += ["--after-cursor", cursor]
    else:
        # Primera vez: desde que arranco el agente, no todo el historico ni
        # el minuto anterior, que es su propia instalacion (crea la cuenta
        # shinji-soc, la agrega a "adm" y reinicia fail2ban) y daria
        # alertas falsas. Hasta el primer mensaje no hay cursor: se guarda
        # el inicio para no perder lo que pase entre una lectura y la otra.
        since = state.setdefault("journal_since", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        args += ["--since", since]
    r = subprocess.run(args + JOURNAL_MATCHES, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise RuntimeError(f"journalctl fallo: {r.stderr.strip()[:200]}")
    entries = []
    for line in r.stdout.splitlines()[-MAX_ENTRIES_PER_POLL:]:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        state["journal_cursor"] = rec.get("__CURSOR", state.get("journal_cursor"))
        try:
            ts = datetime.fromtimestamp(int(rec["__REALTIME_TIMESTAMP"]) / 1_000_000, tz=timezone.utc)
        except (KeyError, ValueError):
            ts = datetime.now(timezone.utc)
        message = _message_text(rec.get("MESSAGE"))
        parsed = parse_message(message, ts)
        # De systemd solo los de PID 1 (los servicios del sistema, no los de
        # la sesion de cada usuario).
        if parsed is None and (rec.get("SYSLOG_IDENTIFIER") != "systemd" or str(rec.get("_PID")) == "1"):
            parsed = parse_system(message, ts, rec.get("UNIT"))
        if parsed:
            entries.append(parsed)
    return entries


def _read_auth_log(state: dict) -> list[dict]:
    inode = os.stat(AUTH_LOG).st_ino
    saved = state.get("auth_log") or {}
    if not saved:
        offset = os.path.getsize(AUTH_LOG)
    elif saved.get("inode") != inode:
        offset = 0
    else:
        offset = saved.get("offset", 0)
    entries = []
    now = datetime.now(timezone.utc)
    with open(AUTH_LOG, "r", encoding="utf-8", errors="replace") as fh:
        fh.seek(offset)
        for line in fh:
            # Se lee cada 15 s: la hora de llegada alcanza y evita parsear
            # los distintos formatos de fecha de rsyslog.
            parsed = parse_message(line, now) or parse_system(line, now)
            if parsed:
                entries.append(parsed)
        state["auth_log"] = {"inode": inode, "offset": fh.tell()}
    return entries[-MAX_ENTRIES_PER_POLL:]


def read_new_entries(source: str) -> list[dict]:
    """Logins (SSH/Proxmox) y eventos del sistema mezclados; los del sistema
    tienen la clave "kind" (ver split)."""
    state = _load_state()
    entries = _read_journal(state) if source == "journal" else _read_auth_log(state)
    _save_state(state)
    return entries


def split(entries: list[dict]) -> tuple[list[dict], list[dict]]:
    """(logins, eventos del sistema)."""
    return [e for e in entries if "kind" not in e], [e for e in entries if "kind" in e]
SHINJISOC_EMBED_6_EOF

mkdir -p "$(dirname "$INSTALL_DIR/log_tailer.py")"
cat > "$INSTALL_DIR/log_tailer.py" <<'SHINJISOC_EMBED_7_EOF'
"""Lee nuevas lineas de logs de acceso (formato 'combined' de nginx/apache)
y las devuelve como entradas estructuradas para mandar al servidor.

Guarda el offset leido de cada archivo en un state file (JSON) para no
reprocesar todo el log en cada reinicio del agente, y para tolerar
rotacion de logs:
- si el inodo cambia (logrotate "create"), el archivo nuevo se lee desde
  el inicio;
- si el archivo quedo mas chico que lo ya leido (logrotate "copytruncate":
  mismo archivo, vaciado), tambien.
"""

import json
import os
import re
from datetime import datetime

STATE_PATH = os.environ.get(
    "SHINJI_SOC_LOG_STATE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "log_state.json")
)
# Tope de entradas por lectura: tras horas con el agente detenido, el atraso
# se manda en varias partes y no en un solo envio enorme.
MAX_ENTRIES_PER_READ = 5000

_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"'
)
# Campos entre comillas despues del user-agent. Detras de Cloudflare o de un
# tunel, el log puede llevar al final la IP real del visitante, por ejemplo
# con nginx: log_format ... '"$http_user_agent" "$http_cf_connecting_ip"'.
_TRAILING_QUOTED_RE = re.compile(r'"([^"]*)"')


def is_access_line(line: str) -> bool:
    """La linea tiene formato combined (lo usa discovery para decidir que
    archivos son logs de acceso web)."""
    return bool(_COMBINED_RE.match(line.strip()))


def _load_state(state_path: str) -> dict:
    if os.path.exists(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}
    return {}


def _save_state(state_path: str, state: dict) -> None:
    with open(state_path, "w", encoding="utf-8") as fh:
        json.dump(state, fh)


def _parse_time(text: str) -> str | None:
    """'26/Nov/2026:10:00:00 -0300' -> '2026-11-26T10:00:00-03:00'.

    Con la zona: sin ella, el servidor tomaba la hora local como UTC y en un
    host con hora de Chile las peticiones quedaban 3 horas en el pasado,
    fuera de la ventana de conteo (la fuerza bruta web no se detectaba)."""
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            return datetime.strptime(text if "%z" in fmt else text.split(" ")[0], fmt).isoformat()
        except ValueError:
            continue
    return None


def _parse_line(line: str) -> dict | None:
    match = _COMBINED_RE.match(line)
    if not match:
        return None

    groups = match.groupdict()
    # El ultimo campo extra entre comillas, si hay: el servidor solo lo usa
    # cuando "ip" es la de un proxy de confianza (si no, cualquiera lo inventa).
    extra = [v for v in _TRAILING_QUOTED_RE.findall(line[match.end():]) if v and v != "-"]

    return {
        "ts": _parse_time(groups["time"]),
        "ip": groups["ip"],
        "forwarded_for": extra[-1][:200] if extra else None,
        "method": groups["method"],
        "path": groups["path"],
        "status_code": int(groups["status"]),
        "user_agent": groups["ua"],
    }


def read_new_entries(log_paths: list[str], max_entries: int = MAX_ENTRIES_PER_READ) -> list[dict]:
    """Lineas nuevas de cada archivo desde la ultima lectura. Si devuelve
    max_entries, quedan mas por leer: volver a llamar."""
    return tail(log_paths, STATE_PATH, _parse_line, max_entries)


def tail(log_paths: list[str], state_path: str, parse, max_entries: int) -> list[dict]:
    """Lee las lineas completas nuevas de cada archivo y devuelve las que
    parse() convierte (las que devuelven None se descartan). Lo usa tambien
    waf_watch, con su propio archivo de estado."""
    state = _load_state(state_path)
    entries: list[dict] = []

    for path in log_paths:
        if len(entries) >= max_entries:
            break
        try:
            st = os.stat(path)
        except OSError:
            continue
        saved = state.get(path)

        if saved is None:
            # Primera vez que vemos este archivo: arrancamos desde el final
            # para no mandar todo el historico de golpe.
            offset = st.st_size
        elif saved.get("inode") != st.st_ino or saved.get("offset", 0) > st.st_size:
            # Rotado (inodo nuevo) o truncado en el lugar: desde el inicio.
            offset = 0
        else:
            offset = saved.get("offset", 0)

        try:
            with open(path, "rb") as fh:
                fh.seek(offset)
                while len(entries) < max_entries:
                    raw = fh.readline()
                    if not raw:
                        break
                    if not raw.endswith(b"\n"):
                        # Linea a medio escribir: se lee completa la proxima vez.
                        fh.seek(-len(raw), os.SEEK_CUR)
                        break
                    parsed = parse(raw.decode("utf-8", errors="replace").strip())
                    if parsed:
                        entries.append(parsed)
                new_offset = fh.tell()
        except OSError:
            continue  # sin permiso o borrado justo ahora: los demas siguen

        state[path] = {"inode": st.st_ino, "offset": new_offset}

    _save_state(state_path, state)
    return entries
SHINJISOC_EMBED_7_EOF

mkdir -p "$(dirname "$INSTALL_DIR/main.py")"
cat > "$INSTALL_DIR/main.py" <<'SHINJISOC_EMBED_8_EOF'
"""Agente Shinji SOC: un solo proceso con varias tareas concurrentes.

- discovery: lo primero que hace el agente al arrancar es describir el
  sistema (SO, hardware, servicios, puertos) y mandarlo al servidor, que
  arma un informe con la IA local. Esos mismos datos se usan para
  personalizar que logs y que cuentas de servicio vigila ESTE host, en
  vez de depender de que el admin los tipee a mano para cada maquina
  (log_paths/process_watch.service_users en config.yaml siguen
  funcionando como override manual si estan definidos).
- metrics_loop: CPU/mem/disco/red del host (siempre activo).
- logs_loop: tail de logs de acceso web, para el motor IDS del servidor.
- process_loop: vigilancia de cuentas de servicio (webshell/RCE).
- inventory_loop: paquetes instalados (dpkg), una vez al dia por defecto,
  para que el servidor los cruce contra OSV.dev.
- discovery_loop: repite el descubrimiento una vez al dia (por si se
  instala un servicio nuevo despues) y reenvia el informe.
- commands_loop: ejecuta bloqueos/kills aprobados desde el panel.
- waf_loop: lo que detecta el WAF opcional (waf.sh), si esta instalado.

Corre sin privilegios salvo las acciones puntuales de commands.py, que
usan sudo acotado (ver sudoers/shinji-soc-agent).
"""

import asyncio
import os
import logging

import httpx

import commands
import config
import conn_watch
import discovery
import inventory
import auth_watch
import log_tailer
import metrics
import process_watch
import waf_watch

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("agent")


async def metrics_loop(client: httpx.AsyncClient, base_url: str, headers: dict, interval: int) -> None:
    while True:
        try:
            resp = await client.post(f"{base_url}/api/v1/ingest", json=metrics.collect(), headers=headers)
            resp.raise_for_status()
        except Exception:
            logger.exception("Fallo enviando metricas")
        await asyncio.sleep(interval)


async def logs_loop(client: httpx.AsyncClient, base_url: str, headers: dict, watch: dict) -> None:
    """watch["log_paths"] lo actualiza discovery_loop: un sitio web nuevo se
    empieza a vigilar en el siguiente descubrimiento, sin reiniciar."""
    while True:
        try:
            while watch["log_paths"]:
                entries = await asyncio.to_thread(log_tailer.read_new_entries, watch["log_paths"])
                if entries:
                    resp = await client.post(
                        f"{base_url}/api/v1/logs/ingest", json={"entries": entries}, headers=headers
                    )
                    resp.raise_for_status()
                if len(entries) < log_tailer.MAX_ENTRIES_PER_READ:
                    break  # al dia; si no, sigue mandando el atraso
        except Exception:
            logger.exception("Fallo enviando logs")
        await asyncio.sleep(10)


async def auth_loop(client: httpx.AsyncClient, base_url: str, headers: dict) -> None:
    """Intentos de login por SSH y en la interfaz web de Proxmox (ver
    auth_watch). Si el host no tiene journal legible ni auth.log, no hace nada."""
    source = await asyncio.to_thread(auth_watch.detect_source)
    if not source:
        logger.warning("Sin journal legible ni /var/log/auth.log: no se vigilan los logins SSH")
        return
    logger.info("Vigilando logins SSH/Proxmox desde %s", source)
    while True:
        try:
            entries, system = auth_watch.split(await asyncio.to_thread(auth_watch.read_new_entries, source))
            for start in range(0, len(entries), 1000):
                resp = await client.post(
                    f"{base_url}/api/v1/auth-events/ingest", json={"entries": entries[start:start + 1000]}, headers=headers
                )
                resp.raise_for_status()
            # sudo, su, cuentas y grupos nuevos, servicios caidos (ver auth_watch).
            for start in range(0, len(system), 500):
                resp = await client.post(
                    f"{base_url}/api/v1/system-events/ingest", json={"entries": system[start:start + 500]}, headers=headers
                )
                resp.raise_for_status()
        except Exception:
            logger.exception("Fallo enviando intentos de login")
        await asyncio.sleep(15)


async def process_loop(client: httpx.AsyncClient, base_url: str, headers: dict, pw_config: dict) -> None:
    service_users = pw_config.get("service_users") or []
    interval = pw_config.get("interval_seconds", 10)
    if not service_users:
        return
    while True:
        try:
            anomalies = process_watch.scan(service_users)
            if anomalies:
                resp = await client.post(
                    f"{base_url}/api/v1/process-events/ingest", json={"events": anomalies}, headers=headers
                )
                resp.raise_for_status()
        except Exception:
            logger.exception("Fallo vigilando procesos")
        await asyncio.sleep(interval)


async def send_system_report(client: httpx.AsyncClient, base_url: str, headers: dict) -> tuple[dict, bool]:
    # En un hilo: buscar logs puede tardar varios segundos en un /home grande
    # y no tiene que frenar el envio de metricas ni de logs.
    report = await asyncio.to_thread(discovery.full_report)
    try:
        resp = await client.post(f"{base_url}/api/v1/system-report/ingest", json=report, headers=headers)
        resp.raise_for_status()
        logger.info("Informe de sistema enviado")
        return report, True
    except Exception:
        logger.exception("Fallo enviando el informe de sistema")
        return report, False


def apply_log_paths(report: dict, watch: dict, manual_log_paths: bool) -> None:
    if manual_log_paths:
        return
    new_paths = report.get("log_paths", [])
    if new_paths != watch["log_paths"]:
        logger.info("Logs de acceso a vigilar actualizados: %s", new_paths)
        watch["log_paths"] = new_paths


async def discovery_loop(client: httpx.AsyncClient, base_url: str, headers: dict, interval: int,
                         watch: dict, manual_log_paths: bool) -> None:
    while True:
        await asyncio.sleep(interval)
        report, _ = await send_system_report(client, base_url, headers)
        apply_log_paths(report, watch, manual_log_paths)


# Si el envio falla (servidor reiniciandose, red), reintentar pronto: con
# el intervalo normal (1 dia) un corte justo al arrancar el agente dejaba
# el host un dia entero con el inventario viejo (paso en un host real).
INVENTORY_RETRY_SECONDS = 300


async def inventory_loop(client: httpx.AsyncClient, base_url: str, headers: dict, interval: int) -> None:
    while True:
        wait = interval
        try:
            await inventory.send(client, base_url, headers)
        except Exception:
            logger.exception("Fallo enviando inventario de paquetes, reintento en %ss", INVENTORY_RETRY_SECONDS)
            wait = min(interval, INVENTORY_RETRY_SECONDS)
        await asyncio.sleep(wait)


async def connections_loop(client: httpx.AsyncClient, base_url: str, headers: dict, interval: int) -> None:
    tracker = conn_watch.Tracker()
    interval = max(interval, 10)
    while True:
        try:
            listeners, outbound = await asyncio.to_thread(conn_watch.snapshot)
            body = tracker.payload(listeners, outbound)
            if body:
                resp = await client.post(f"{base_url}/api/v1/connections/ingest", json=body, headers=headers)
                if resp.status_code == 404:
                    # Panel de una version sin este endpoint: no insistir.
                    logger.warning("El panel no recibe conexiones (version anterior); se desactiva este monitoreo")
                    return
                resp.raise_for_status()
        except Exception:
            logger.exception("Fallo vigilando conexiones")
        await asyncio.sleep(interval)


# Si el informe no se pudo mandar tras un cambio del WAF, reintentar con
# esta pausa (cada intento vuelve a buscar logs).
WAF_REPORT_RETRY_SECONDS = 60


async def waf_loop(client: httpx.AsyncClient, base_url: str, headers: dict, watch: dict,
                   manual_log_paths: bool, initial_report: dict) -> None:
    """Lo que detecta el WAF opcional (agent/waf.sh). Si no esta instalado,
    revisa cada minuto por si se instala despues.

    Ademas, si el WAF cambia por consola (instalado, sitio agregado o quitado,
    modo cambiado, desinstalado), reenvia el informe del sistema: sin eso el
    panel lo mostraba recien al dia siguiente. Un sitio nuevo trae su log de
    acceso, que asi se empieza a vigilar enseguida."""
    announced = False

    def local_state(report: dict | None = None):
        # Modo y sitios del WAF, y el resultado de la ultima revision de la
        # actualizacion automatica (para que un fallo se vea en el panel).
        if report is not None:
            return ((report.get("waf_mode"), tuple(report.get("waf_sites") or [])),
                    (report.get("agent_update") or {}).get("result"))
        return waf_watch.state(), (discovery.detect_agent_version().get("agent_update") or {}).get("result")

    last_state = local_state(initial_report)
    retry_at = 0.0
    loop = asyncio.get_running_loop()
    while True:
        try:
            current = await asyncio.to_thread(local_state)
            if current != last_state and loop.time() >= retry_at:
                (mode, sites), update_result = current
                logger.info("Cambio el WAF (modo: %s, %s sitios) o la actualizacion (%s): reenviando el informe",
                            mode or "no instalado", len(sites), update_result or "-")
                report, sent = await send_system_report(client, base_url, headers)
                apply_log_paths(report, watch, manual_log_paths)
                if sent:
                    last_state = local_state(report)
                else:
                    retry_at = loop.time() + WAF_REPORT_RETRY_SECONDS
        except Exception:
            logger.exception("Fallo revisando el estado del WAF")
        try:
            if waf_watch.available():
                if not announced:
                    logger.info("Leyendo lo que detecta el WAF desde %s", waf_watch.AUDIT_LOG)
                    announced = True
                while True:
                    entries = await asyncio.to_thread(waf_watch.read_new_entries)
                    if entries:
                        resp = await client.post(
                            f"{base_url}/api/v1/waf/ingest",
                            json={"mode": waf_watch.mode(), "entries": entries}, headers=headers,
                        )
                        if resp.status_code == 404:
                            logger.warning("El panel no recibe eventos del WAF (version anterior); se desactiva")
                            return
                        resp.raise_for_status()
                    if len(entries) < waf_watch.MAX_ENTRIES_PER_READ:
                        break
        except Exception:
            logger.exception("Fallo enviando lo detectado por el WAF")
        await asyncio.sleep(10 if waf_watch.available() else 60)


async def commands_loop(
    client: httpx.AsyncClient, base_url: str, headers: dict, interval: int, fail2ban_jail: str
) -> None:
    while True:
        try:
            await commands.poll_and_execute(client, base_url, headers, fail2ban_jail)
        except Exception:
            logger.exception("Fallo consultando/ejecutando comandos")
        await asyncio.sleep(interval)


async def main() -> None:
    cfg = config.load()
    base_url = cfg["server_url"].rstrip("/")
    headers = {"X-API-Key": cfg["api_key"]}

    logger.info("Agente Shinji SOC iniciado, servidor=%s", base_url)

    # Panel con HTTPS de una CA propia (certificado no publico):
    # SHINJI_SOC_CA_FILE apunta a su certificado raiz. Sin la variable se
    # usan las CAs del sistema (sirve para Let's Encrypt y para http://).
    verify = os.environ.get("SHINJI_SOC_CA_FILE") or True
    async with httpx.AsyncClient(timeout=30, verify=verify) as client:
        # Lo primero que hace el agente, antes de arrancar a monitorear:
        # describir el sistema. El resto de los loops usa ese resultado
        # para personalizarse a este host en particular.
        report, _ = await send_system_report(client, base_url, headers)

        log_paths = cfg["log_paths"] or report.get("log_paths", [])
        if not cfg["log_paths"]:
            logger.info("log_paths autodetectados para este host: %s", log_paths)
            if report.get("other_log_paths_total"):
                logger.info("%s logs mas encontrados que no son de acceso web: no se leen",
                            report["other_log_paths_total"])
        watch = {"log_paths": log_paths}

        process_watch_cfg = dict(cfg["process_watch"])
        if not process_watch_cfg.get("service_users"):
            process_watch_cfg["service_users"] = report.get("service_accounts", [])
            if process_watch_cfg["service_users"]:
                logger.info("Cuentas de servicio autodetectadas: %s", process_watch_cfg["service_users"])

        conn_cfg = cfg.get("connections") or {}
        await asyncio.gather(
            metrics_loop(client, base_url, headers, cfg["metrics_interval_seconds"]),
            logs_loop(client, base_url, headers, watch),
            process_loop(client, base_url, headers, process_watch_cfg),
            auth_loop(client, base_url, headers),
            inventory_loop(client, base_url, headers, cfg["inventory_interval_seconds"]),
            discovery_loop(client, base_url, headers, cfg["discovery_interval_seconds"], watch, bool(cfg["log_paths"])),
            commands_loop(client, base_url, headers, cfg["command_poll_interval_seconds"], cfg["fail2ban_jail"]),
            waf_loop(client, base_url, headers, watch, bool(cfg["log_paths"]), report),
            *([connections_loop(client, base_url, headers, int(conn_cfg.get("interval_seconds", 60)))]
              if conn_cfg.get("enabled", True) else []),
        )


if __name__ == "__main__":
    asyncio.run(main())
SHINJISOC_EMBED_8_EOF

mkdir -p "$(dirname "$INSTALL_DIR/metrics.py")"
cat > "$INSTALL_DIR/metrics.py" <<'SHINJISOC_EMBED_9_EOF'
import os
import time
from datetime import datetime, timezone

import psutil

# Para calcular Kbps de red hace falta la lectura anterior (los contadores
# de psutil son acumulados desde el boot, no una tasa). Se guarda en modulo
# porque metrics_loop llama collect() siempre desde el mismo proceso.
_last_net: tuple[float, int, int] | None = None


def _net_rates(net) -> tuple[float | None, float | None]:
    global _last_net
    now = time.monotonic()
    rx_kbps = tx_kbps = None

    if _last_net is not None:
        last_ts, last_rx, last_tx = _last_net
        elapsed = now - last_ts
        if elapsed > 0:
            rx_kbps = max(0.0, (net.bytes_recv - last_rx) * 8 / 1000 / elapsed)
            tx_kbps = max(0.0, (net.bytes_sent - last_tx) * 8 / 1000 / elapsed)

    _last_net = (now, net.bytes_recv, net.bytes_sent)
    return rx_kbps, tx_kbps


def collect() -> dict:
    cpu_total = psutil.cpu_percent(interval=1)
    cpu_times = psutil.cpu_times_percent(interval=None)  # misma ventana que el cpu_percent de arriba

    mem = psutil.virtual_memory()
    swap = psutil.swap_memory()
    disk = psutil.disk_usage("/")
    net = psutil.net_io_counters()
    net_rx_kbps, net_tx_kbps = _net_rates(net)

    try:
        load1, load5, load15 = os.getloadavg()
    except (AttributeError, OSError):
        load1, load5, load15 = (None, None, None)

    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "cpu_percent": cpu_total,
        "cpu_user_percent": getattr(cpu_times, "user", None),
        "cpu_system_percent": getattr(cpu_times, "system", None),
        "cpu_iowait_percent": getattr(cpu_times, "iowait", None),  # no existe en Windows/macOS
        "cpu_steal_percent": getattr(cpu_times, "steal", None),  # solo tiene sentido en VMs Linux
        "mem_percent": mem.percent,
        "mem_used_mb": mem.used / (1024 * 1024),
        "mem_total_mb": mem.total / (1024 * 1024),
        "mem_available_mb": mem.available / (1024 * 1024),
        "mem_buffers_mb": getattr(mem, "buffers", 0) / (1024 * 1024),
        "mem_cached_mb": getattr(mem, "cached", 0) / (1024 * 1024),
        "mem_shared_mb": getattr(mem, "shared", 0) / (1024 * 1024),
        "swap_percent": swap.percent,
        "swap_used_mb": swap.used / (1024 * 1024),
        "swap_total_mb": swap.total / (1024 * 1024),
        "disk_percent": disk.percent,
        "disk_used_gb": disk.used / (1024 ** 3),
        "disk_total_gb": disk.total / (1024 ** 3),
        "load1": load1,
        "load5": load5,
        "load15": load15,
        "net_rx_bytes": net.bytes_recv,
        "net_tx_bytes": net.bytes_sent,
        "net_rx_kbps": net_rx_kbps,
        "net_tx_kbps": net_tx_kbps,
        "uptime_seconds": int(time.time() - psutil.boot_time()),
    }
SHINJISOC_EMBED_9_EOF

mkdir -p "$(dirname "$INSTALL_DIR/process_watch.py")"
cat > "$INSTALL_DIR/process_watch.py" <<'SHINJISOC_EMBED_10_EOF'
"""Vigila procesos de cuentas de servicio (www-data, nginx, etc.) buscando
ejecucion de binarios que normalmente no deberian correr bajo esas cuentas
(shells, intepretes, herramientas de red) -- indicador clasico de webshell
o ejecucion remota de comandos (RCE).

Es un heuristico por lista, no deteccion de comportamiento entrenada: va a
tener falsos positivos si la aplicacion legitimamente hace shell_exec/etc.
Por eso el servidor solo sugiere la accion, no la aplica solo.
"""

import os

import psutil

SUSPICIOUS_BINARIES = {
    "bash", "sh", "dash", "zsh", "ksh", "csh",
    "nc", "ncat", "netcat", "socat", "nmap",
    "wget", "curl",
    "python", "python2", "python3",
    "perl", "perl5",
    "php",
    "telnet",
}

# Scripts de sistema que corren legitimamente con un interprete de la lista
# de arriba bajo una cuenta de servicio. Coincidencia EXACTA de interprete +
# opciones + ruta del script, no "el script aparece en algun argumento":
# "perl -e CODIGO /usr/bin/pg_ctlcluster" corre CODIGO (con -e perl no busca
# archivo). Las opciones deben incluir -T: en modo taint perl ignora
# PERL5OPT/PERL5LIB/PERLLIB, asi que no se puede inyectar codigo por el
# entorno a un script permitido. Rutas en /usr/bin: la cuenta de servicio
# no puede reemplazarlas.
TRUSTED_SCRIPTS = {
    # systemd arranca/para PostgreSQL de Debian asi (postgresql@.service).
    ("perl", ("-wT",), "/usr/bin/pg_ctlcluster"),
    # Proxmox VE: interfaz web (puerto 8006) y proxy de consolas SPICE
    # (3128), corren como www-data. Reportados en un host real cada vez que
    # el agente se reiniciaba.
    ("perl", ("-T",), "/usr/bin/pveproxy"),
    ("perl", ("-T",), "/usr/bin/spiceproxy"),
}

_reported_pids: set[int] = set()


def _basename(cmdline: list[str]) -> str | None:
    if not cmdline:
        return None
    return os.path.basename(cmdline[0]).lower()


def _is_trusted_script(binary: str, cmdline: list[str]) -> bool:
    for interpreter, flags, script in TRUSTED_SCRIPTS:
        n = len(flags)
        if binary == interpreter and tuple(cmdline[1:1 + n]) == flags and cmdline[1 + n:2 + n] == [script]:
            return True
    return False


def scan(service_users: list[str]) -> list[dict]:
    if not service_users:
        return []

    users = set(service_users)
    anomalies: list[dict] = []
    live_pids: set[int] = set()

    for proc in psutil.process_iter(["pid", "username", "cmdline", "ppid"]):
        try:
            info = proc.info
            pid = info["pid"]
            live_pids.add(pid)

            if info["username"] not in users:
                continue

            binary = _basename(info["cmdline"])
            if binary not in SUSPICIOUS_BINARIES or pid in _reported_pids:
                continue
            if _is_trusted_script(binary, info["cmdline"]):
                continue

            parent_cmdline = None
            try:
                parent_cmdline = " ".join(psutil.Process(info["ppid"]).cmdline())
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

            anomalies.append(
                {
                    "user": info["username"],
                    "pid": pid,
                    "cmdline": " ".join(info["cmdline"]),
                    "parent_cmdline": parent_cmdline,
                }
            )
            _reported_pids.add(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    _reported_pids.intersection_update(live_pids)
    return anomalies
SHINJISOC_EMBED_10_EOF

mkdir -p "$(dirname "$INSTALL_DIR/proc_context.py")"
cat > "$INSTALL_DIR/proc_context.py" <<'SHINJISOC_EMBED_11_EOF'
"""Quien abrio un proceso: la cadena de padres, el servicio de systemd o la
sesion que lo lanzo, el usuario que habia iniciado sesion y el paquete
Debian del programa.

Todo sale de /proc/<pid>/{status,stat,cgroup,loginuid,cmdline}, legibles por
cualquier usuario (salvo que /proc se monte con hidepid), asi que el agente
no necesita sudo para esto. El paquete sale de `dpkg-query -S`, que solo lee
/var/lib/dpkg.

- loginuid es el usuario con el que alguien inicio sesion (SSH o consola) y
  se hereda aunque despues use sudo: dice quien lo abrio "a mano". Los
  procesos que lanza systemd no tienen (4294967295).
- cgroup dice el servicio de systemd (nginx.service), la sesion de un
  usuario (session-5.scope) o el contenedor (libpod-..., docker-..., lxc).
"""

import os
import re
import shutil
import subprocess
import time

try:
    import pwd
except ImportError:  # Windows (tests)
    pwd = None

PROC = "/proc"
MAX_PARENTS = 4
NO_LOGINUID = 4294967295
CMDLINE_CHARS = 300
PACKAGE_TIMEOUT = 5

_SESSION_RE = re.compile(r"/user-(\d+)\.slice/session-([^/]+)\.scope")
_USER_SERVICE_RE = re.compile(r"/user@(\d+)\.service/(?:.*/)?([^/]+\.service)")
_UNIT_RE = re.compile(r"/([^/]+\.service)(?:/|$)")
_CONTAINERS = (
    (re.compile(r"libpod-(?:conmon-)?([0-9a-f]{12})"), "podman"),
    (re.compile(r"docker-([0-9a-f]{12})"), "docker"),
    (re.compile(r"/docker/([0-9a-f]{12})"), "docker"),
    (re.compile(r"/lxc(?:\.payload)?[./](\d+)"), "lxc"),
)


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _user_name(uid: int) -> str | None:
    if pwd is None:
        return str(uid)
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def parse_status(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key == "Name":
            out["name"] = value.strip()
        elif key == "PPid":
            out["ppid"] = int(value.split()[0]) if value.split() else 0
        elif key == "Uid":
            out["uid"] = int(value.split()[0]) if value.split() else None
    return out


def parse_cgroup(text: str) -> dict:
    """{unit, session_uid, container} de /proc/<pid>/cgroup (v2 o v1)."""
    out: dict = {}
    paths = [line.split(":", 2)[2] for line in text.splitlines() if line.count(":") >= 2]
    # v2 tiene una sola linea "0::/..."; en v1 sirve la de name=systemd.
    path = next((p for p in paths if p and p != "/"), "")
    for line in text.splitlines():
        if ":name=systemd:" in line:
            path = line.split(":", 2)[2]
    for regex, kind in _CONTAINERS:
        match = regex.search(path)
        if match:
            out["container"] = f"{kind} {match.group(1)}"
            break
    session = _SESSION_RE.search(path)
    if session:
        out["session_uid"] = int(session.group(1))
        out["session"] = session.group(2)
        return out
    user_service = _USER_SERVICE_RE.search(path)
    if user_service:
        out["session_uid"] = int(user_service.group(1))
        out["unit"] = user_service.group(2)
        return out
    unit = _UNIT_RE.search(path)
    if unit:
        out["unit"] = unit.group(1)
    return out


def _start_time(pid: int, proc: str) -> float | None:
    """Hora de inicio (epoch) desde el campo 22 de stat y el btime del sistema."""
    stat = _read(f"{proc}/{pid}/stat")
    if ")" not in stat:
        return None
    fields = stat.rsplit(")", 1)[1].split()
    try:
        ticks = int(fields[19])
        btime = next(int(line.split()[1]) for line in _read(f"{proc}/stat").splitlines()
                     if line.startswith("btime "))
        return btime + ticks / os.sysconf("SC_CLK_TCK")
    except (IndexError, ValueError, StopIteration, AttributeError, OSError):
        return None


def _cmdline(pid: int, proc: str) -> str:
    return _read(f"{proc}/{pid}/cmdline").replace("\0", " ").strip()[:CMDLINE_CHARS]


_package_cache: dict[str, str | None] = {}


def package_of(program: str | None) -> str | None:
    """Paquete Debian dueno del programa (o None). Con cache: dpkg-query
    tarda unas decenas de ms."""
    if not program:
        return None
    path = program if program.startswith("/") else shutil.which(program)
    if not path:
        return None
    if path not in _package_cache:
        package = None
        try:
            out = subprocess.run(["dpkg-query", "-S", path], capture_output=True, text=True, timeout=PACKAGE_TIMEOUT)
            if out.returncode == 0 and ":" in out.stdout:
                package = out.stdout.split(":", 1)[0].split(",")[0].strip()[:64] or None
        except (OSError, subprocess.TimeoutExpired):
            pass
        if len(_package_cache) > 500:
            _package_cache.clear()
        _package_cache[path] = package
    return _package_cache[path]


def context(pid: int | None, proc: str = PROC, with_package: bool = True) -> dict | None:
    """Contexto de un proceso, o None si no hay PID o ya termino."""
    if not pid:
        return None
    status = parse_status(_read(f"{proc}/{pid}/status"))
    if not status:
        return None
    ctx: dict = {}
    cgroup = parse_cgroup(_read(f"{proc}/{pid}/cgroup"))
    if cgroup.get("unit"):
        ctx["unit"] = cgroup["unit"][:128]
    if cgroup.get("container"):
        ctx["container"] = cgroup["container"][:64]
    if "session_uid" in cgroup:
        ctx["session_user"] = _user_name(cgroup["session_uid"])
    loginuid = _read(f"{proc}/{pid}/loginuid").strip()
    if loginuid.isdigit() and int(loginuid) != NO_LOGINUID:
        ctx["login_user"] = _user_name(int(loginuid))
    started = _start_time(pid, proc)
    if started:
        ctx["started_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started))

    argv0 = _cmdline(pid, proc).split(" ", 1)[0] or None
    if argv0:
        ctx["program"] = argv0[:200]
        if with_package:
            package = package_of(argv0)
            if package:
                ctx["package"] = package

    parents = []
    ppid = status.get("ppid") or 0
    while ppid > 1 and len(parents) < MAX_PARENTS:
        parent = parse_status(_read(f"{proc}/{ppid}/status"))
        if not parent:
            break
        parents.append({"pid": ppid, "name": parent.get("name", "")[:64],
                        "user": _user_name(parent["uid"]) if parent.get("uid") is not None else None,
                        "cmdline": _cmdline(ppid, proc)})
        ppid = parent.get("ppid") or 0
    if ppid == 1:
        # PID 1 es systemd en un host normal; en un contenedor puede ser otro.
        init = parse_status(_read(f"{proc}/1/status")).get("name") or "init"
        parents.append({"pid": 1, "name": init[:64], "user": "root", "cmdline": ""})
    ctx["parents"] = parents
    return ctx


class Cache:
    """El contexto de un PID no cambia mientras el proceso vive: se guarda
    por (pid, hora de inicio) para no releer /proc ni llamar a dpkg en cada
    vuelta."""

    def __init__(self) -> None:
        self._items: dict[int, tuple[str | None, dict | None]] = {}

    def get(self, pid: int | None, proc: str = PROC) -> dict | None:
        if not pid:
            return None
        stamp = _read(f"{proc}/{pid}/stat").rsplit(")", 1)[-1].split()[19:20]
        key = stamp[0] if stamp else None
        hit = self._items.get(pid)
        if hit and hit[0] == key and key is not None:
            return hit[1]
        value = context(pid, proc)
        if len(self._items) > 2000:
            self._items.clear()
        self._items[pid] = (key, value)
        return value
SHINJISOC_EMBED_11_EOF

mkdir -p "$(dirname "$INSTALL_DIR/waf_watch.py")"
cat > "$INSTALL_DIR/waf_watch.py" <<'SHINJISOC_EMBED_12_EOF'
"""Lo que detecta el WAF opcional (waf.sh: nginx + ModSecurity + OWASP CRS).

ModSecurity escribe una linea JSON por peticion sospechosa en
/var/log/shinji-soc-waf/audit.log. Aca se queda solo con las que superan el
umbral de CRS (las que el WAF bloquea, o bloquearia en modo deteccion) y se
manda un resumen: hora, IP, metodo, ruta, codigo de respuesta y las reglas
que coincidieron. Nunca las cabeceras (llevan cookies de sesion) ni los
cuerpos.
"""

import json
import os
from datetime import datetime

import log_tailer

AUDIT_LOG = os.environ.get("SHINJI_SOC_WAF_LOG", "/var/log/shinji-soc-waf/audit.log")
MODE_FILE = "/etc/shinji-soc-waf/modo.conf"
STATE_PATH = os.environ.get(
    "SHINJI_SOC_WAF_STATE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "waf_state.json")
)
MAX_ENTRIES_PER_READ = 1000

# Reglas de CRS que suman el puntaje y deciden el bloqueo: entrante
# (949110) y saliente (959100). Las 2000xx son de la configuracion base
# (cuerpo de la peticion que no se puede analizar) y bloquean por si solas.
THRESHOLD_RULES = {"949110", "959100"}
SUMMARY_RULES = THRESHOLD_RULES | {"980130", "980140", "980170"}
MAX_RULES = 8
SEVERITY_NAMES = {"0": "emergencia", "1": "alerta", "2": "critica", "3": "error", "4": "advertencia", "5": "aviso"}


def available() -> bool:
    return os.path.exists(AUDIT_LOG)


def mode() -> str | None:
    """'bloqueo' o 'deteccion', segun /etc/shinji-soc-waf/modo.conf."""
    try:
        with open(MODE_FILE, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return None
    return "bloqueo" if "SecRuleEngine On" in text else "deteccion"


def sites() -> list[str]:
    """Los sitios que protege, como 'amp: 127.0.0.1:8081 -> http://127.0.0.1:8080'."""
    folder = "/etc/shinji-soc-waf/sitios"
    result = []
    try:
        names = sorted(n for n in os.listdir(folder) if n.endswith(".conf"))
    except OSError:
        return []
    for name in names:
        try:
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                first = fh.readline()
        except OSError:
            continue
        marker = "del WAF de Shinji SOC: "
        target = first.split(marker, 1)[1].strip() if marker in first else ""
        result.append(f"{name[:-5]}: {target}"[:200])
    return result


def state() -> tuple[str | None, tuple[str, ...]]:
    """Modo y sitios del WAF, para notar cuando cambian (instalado, sitio
    agregado o quitado, modo cambiado por consola, desinstalado)."""
    current = mode()
    return current, tuple(sites()) if current else ()


def _parse_time(text: str) -> str | None:
    """'Thu Nov 26 13:17:07 2026' esta en la hora local del host, sin zona:
    se le agrega la zona del sistema, que es la del propio host."""
    try:
        return datetime.strptime(text, "%a %b %d %H:%M:%S %Y").astimezone().isoformat()
    except (TypeError, ValueError):
        return None


def parse_line(line: str) -> dict | None:
    try:
        tx = json.loads(line)["transaction"]
    except (ValueError, KeyError, TypeError):
        return None
    if not isinstance(tx, dict):
        return None
    messages = [m for m in tx.get("messages") or [] if isinstance(m, dict)]
    rule_ids = {str((m.get("details") or {}).get("ruleId", "")) for m in messages}
    response = tx.get("response") or {}
    if not (rule_ids & THRESHOLD_RULES or any(r.startswith("2000") for r in rule_ids)):
        return None  # solo avisos sueltos, por debajo del umbral
    # En modo deteccion el motor figura como "DetectionOnly" y no bloquea.
    blocked = (tx.get("producer") or {}).get("secrules_engine") == "Enabled"

    score = None
    rules = []
    for m in messages:
        details = m.get("details") or {}
        rid = str(details.get("ruleId", ""))
        text = str(m.get("message") or "")
        if rid in ("949110", "959100") and "Total Score:" in text:
            try:
                score = int(text.split("Total Score:", 1)[1].strip(" )").split(")")[0])
            except ValueError:
                pass
        if rid in SUMMARY_RULES or len(rules) >= MAX_RULES:
            continue
        if any(r["id"] == rid for r in rules):
            continue
        tags = [t for t in details.get("tags") or [] if isinstance(t, str) and t.startswith("attack-")]
        rules.append({
            "id": rid[:12],
            "msg": text[:160],
            "severity": SEVERITY_NAMES.get(str(details.get("severity", "")), str(details.get("severity", ""))[:12]),
            "attack": tags[0][7:][:32] if tags else None,
            "data": str(details.get("data") or "")[:200],
        })

    request = tx.get("request") or {}
    host = (request.get("headers") or {}).get("Host") or (request.get("headers") or {}).get("host")
    return {
        "ts": _parse_time(tx.get("time_stamp")),
        "ip": str(tx.get("client_ip") or "")[:64],
        "method": str(request.get("method") or "")[:16],
        "uri": str(request.get("uri") or "")[:500],
        "host": str(host)[:200] if host else None,
        "status_code": response.get("http_code") if isinstance(response.get("http_code"), int) else None,
        "blocked": bool(blocked),
        "score": score,
        "rules": rules,
    }


def read_new_entries(max_entries: int = MAX_ENTRIES_PER_READ) -> list[dict]:
    return log_tailer.tail([AUDIT_LOG], STATE_PATH, parse_line, max_entries)
SHINJISOC_EMBED_12_EOF

mkdir -p "$(dirname "$INSTALL_DIR/requirements.txt")"
cat > "$INSTALL_DIR/requirements.txt" <<'SHINJISOC_EMBED_13_EOF'
psutil==6.1.0
httpx==0.27.2
PyYAML==6.0.2
SHINJISOC_EMBED_13_EOF

mkdir -p "$(dirname "$INSTALL_DIR/kill_process.sh")"
cat > "$INSTALL_DIR/kill_process.sh" <<'SHINJISOC_EMBED_14_EOF'
#!/usr/bin/env bash
# Mata un proceso SOLO si su cmdline actual todavia contiene la cadena
# esperada, para evitar matar un PID reciclado que ya no es el proceso
# que disparo la alerta. Pensado para correr via sudo (ver sudoers/).
set -euo pipefail

PID="${1:?uso: kill_process.sh <pid> <substring_esperado>}"
EXPECTED="${2:-}"

if [[ ! -r "/proc/$PID/cmdline" ]]; then
  echo "pid $PID ya no existe" >&2
  exit 1
fi

CMDLINE=$(tr '\0' ' ' < "/proc/$PID/cmdline")

if [[ -n "$EXPECTED" && "$CMDLINE" != *"$EXPECTED"* ]]; then
  echo "cmdline actual ('$CMDLINE') no coincide con lo esperado, aborto por seguridad" >&2
  exit 2
fi

kill -9 "$PID"
echo "pid $PID terminado (cmdline: $CMDLINE)"
SHINJISOC_EMBED_14_EOF
chmod 755 "$INSTALL_DIR/kill_process.sh"

mkdir -p "$(dirname "$INSTALL_DIR/grant_log_access.sh")"
cat > "$INSTALL_DIR/grant_log_access.sh" <<'SHINJISOC_EMBED_15_EOF'
#!/usr/bin/env bash
# Da a shinji-soc permiso de LECTURA (via ACL -- nunca toca duenos ni
# permisos existentes, nunca agrega escritura) sobre una carpeta o
# archivo que discovery.py encontro pero no pudo abrir/leer. Pensado
# para correr via sudo (ver sudoers/shinji-soc-agent).
#
# Solo opera dentro de las mismas rutas donde discovery.py busca logs
# (ver LOG_SCAN_ROOTS en discovery.py) -- y nunca sobre /root: el riesgo
# de dar lectura recursiva al home de root (claves SSH, etc.) no vale la
# pena por un log que casi seguro no esta ahi. Si el log que falta
# resulta estar en /root, hay que revisarlo a mano por ssh.
set -euo pipefail

TARGET="${1:?uso: grant_log_access.sh <ruta absoluta>}"

if [[ "$TARGET" != /* ]]; then
  echo "la ruta debe ser absoluta" >&2
  exit 1
fi

if [[ ! -e "$TARGET" ]]; then
  echo "la ruta no existe: $TARGET" >&2
  exit 1
fi

RESOLVED=$(realpath -e "$TARGET")

ALLOWED_PREFIXES=("/var/log" "/opt" "/srv" "/home")
allowed=0
for prefix in "${ALLOWED_PREFIXES[@]}"; do
  if [[ "$RESOLVED" == "$prefix" || "$RESOLVED" == "$prefix"/* ]]; then
    allowed=1
    break
  fi
done
if [[ "$allowed" -ne 1 ]]; then
  echo "ruta fuera de lo permitido ($RESOLVED) -- solo /var/log, /opt, /srv o /home (nunca /root)" >&2
  exit 2
fi

if ! command -v setfacl &>/dev/null; then
  echo "setfacl no esta instalado (paquete 'acl')" >&2
  exit 3
fi

if [[ -d "$RESOLVED" ]]; then
  # rX en vez de rx: la X mayuscula solo da ejecucion (necesaria para
  # poder "entrar") a lo que ya es un directorio, nunca a un archivo
  # suelto -- no vuelve ejecutable nada que no lo fuera.
  setfacl -R -m u:shinji-soc:rX "$RESOLVED"
  # ACL por defecto: para que los logs que esa app cree DESPUES de hoy
  # (rotacion diaria, nuevas instancias, etc.) hereden el mismo permiso
  # sin tener que repetir esto cada vez.
  setfacl -R -d -m u:shinji-soc:rX "$RESOLVED"
else
  setfacl -m u:shinji-soc:r "$RESOLVED"
fi

# Lista de rutas otorgadas, para que uninstall.sh las quite sin tener que
# recorrer todo /home y /opt buscando ACLs.
GRANTED="$(dirname "$(realpath "$0")")/granted_paths"
grep -qxF "$RESOLVED" "$GRANTED" 2>/dev/null || echo "$RESOLVED" >> "$GRANTED"

echo "acceso de lectura otorgado a shinji-soc sobre $RESOLVED"
SHINJISOC_EMBED_15_EOF
chmod 755 "$INSTALL_DIR/grant_log_access.sh"

mkdir -p "$(dirname "/usr/local/sbin/shinji-soc-uninstall")"
cat > "/usr/local/sbin/shinji-soc-uninstall" <<'SHINJISOC_EMBED_16_EOF'
#!/usr/bin/env bash
# Quita el agente de Shinji SOC de este host: todo lo que puso install.sh.
# Tambien quita un agente instalado con el nombre anterior del proyecto
# (Prox Secure: /opt/prox-secure-agent, usuario prox-secure).
#
# Uso (como root):
#   shinji-soc-uninstall              pide confirmacion
#   shinji-soc-uninstall --dry-run    solo muestra lo que haria
#   shinji-soc-uninstall --yes        sin preguntar
# (install.sh lo deja instalado como /usr/local/sbin/shinji-soc-uninstall;
# tambien se puede copiar y correr con "sudo bash uninstall.sh".)
#
# Quita: el servicio, la carpeta del agente en /opt (incluida su API key),
# el sudoers del agente, su jail de fail2ban (las IPs bloqueadas desde el
# panel quedan desbloqueadas), los permisos de lectura (ACL) que se dieron
# desde el panel con "Dar acceso", y el usuario del agente.
#
# No quita los paquetes que instalo install.sh (python3-venv, fail2ban,
# acl, sudo): pueden estar en uso por otras cosas. Tampoco toca el
# servidor: el host y su historial se borran desde el panel.
set -uo pipefail

ACL_ROOTS=(/var/log /opt /srv /home)   # los mismos que permite grant_log_access.sh

# Cada instalacion: nombre|carpeta|servicio|usuario|sudoers|jail|log de fail2ban|comando
INSTALLS=(
  "Shinji SOC|/opt/shinji-soc-agent|shinji-soc-agent|shinji-soc|/etc/sudoers.d/shinji-soc-agent|shinjisoc|/var/log/shinji-soc-fail2ban.log|/usr/local/sbin/shinji-soc-uninstall"
  "Prox Secure (nombre anterior)|/opt/prox-secure-agent|prox-secure-agent|prox-secure|/etc/sudoers.d/prox-secure-agent|proxsecure|/var/log/prox-secure-fail2ban.log|/usr/local/sbin/prox-secure-uninstall"
)

DRY_RUN=0
ASSUME_YES=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    -y|--yes) ASSUME_YES=1 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "Opcion desconocida: $arg (usa --dry-run, --yes o --help)" >&2; exit 2 ;;
  esac
done

if [ "$EUID" -ne 0 ] && [ "$DRY_RUN" -eq 0 ]; then
  echo "Hay que correrlo como root (sudo)." >&2
  exit 1
fi

run() {
  # Muestra cada accion; en --dry-run no la ejecuta.
  echo "  + $*"
  if [ "$DRY_RUN" -eq 0 ]; then
    "$@" || echo "    (fallo, se sigue con el resto)" >&2
  fi
}

have() { command -v "$1" >/dev/null 2>&1; }

echo "Desinstalacion del agente de Shinji SOC en $(hostname)"
[ "$DRY_RUN" -eq 1 ] && echo "(simulacion: no se cambia nada)"

# Rutas donde "Dar acceso" (grant_log_access.sh) dio lectura a $user, sin
# las que quedan dentro de otra de la lista (se quitan juntas, con -R).
# Primero, la lista que guarda grant_log_access.sh. Los agentes anteriores
# no la tienen: entonces se busca, pero no archivo por archivo en todo el
# arbol (con carpetas de cientos de miles de archivos tardaba demasiado),
# sino en las carpetas (Dar acceso sobre una carpeta deja una ACL en ella)
# y en los archivos con nombre de log (Dar acceso sobre un archivo suelto:
# discovery.py solo ofrece logs).
acl_paths() {
  local user="$1" dir="$2" roots=() r
  if [ -f "$dir/granted_paths" ]; then
    while IFS= read -r r; do [ -e "$r" ] && printf '%s\n' "$r"; done < "$dir/granted_paths"
    return
  fi
  for r in "${ACL_ROOTS[@]}"; do [ -e "$r" ] && roots+=("$r"); done
  [ "${#roots[@]}" -eq 0 ] && return
  echo "  Buscando permisos de lectura de $user en ${roots[*]} (con carpetas muy grandes puede tardar unos minutos)..." >&2
  {
    find "${roots[@]}" -xdev -type d -print0 2>/dev/null
    find "${roots[@]}" -xdev -type f \( -name '*.log' -o -name '*.log.*' -o -name '*.logs' \
      -o -path '*/log/*' -o -path '*/logs/*' \) -print0 2>/dev/null
  } | xargs -0 -r getfacl -s -p 2>/dev/null | awk -v u="$user" '
      /^# file: / { file = substr($0, 9); next }
      $0 ~ "^(default:)?user:" u ":" { if (!(file in seen)) { seen[file] = 1; print file } }' \
    | grep -v -e "^$dir\$" -e "^$dir/" \
    | LC_ALL=C sort | awk '{ if (top != "" && index($0, top "/") == 1) next; print; top = $0 }'
}

# --- que hay instalado de cada nombre
found_any=0
declare -A ACL_PATHS FOUND
for entry in "${INSTALLS[@]}"; do
  IFS='|' read -r label dir service user sudoers jail f2blog self <<<"$entry"
  found=0
  lines=()
  [ -d "$dir" ] && { lines+=("agente en $dir"); found=1; }
  [ -f "/etc/systemd/system/$service.service" ] && { lines+=("servicio $service"); found=1; }
  [ -f "$sudoers" ] && { lines+=("sudoers $sudoers"); found=1; }
  [ -f "/etc/fail2ban/jail.d/$jail.conf" ] && { lines+=("jail $jail de fail2ban"); found=1; }
  id -u "$user" >/dev/null 2>&1 && { lines+=("usuario $user"); found=1; }

  # Permisos de lectura (ACL) que dio "Dar acceso". Se buscan antes de
  # borrar el usuario: despues getfacl solo mostraria su numero.
  paths=""
  if have getfacl && id -u "$user" >/dev/null 2>&1; then
    paths=$(acl_paths "$user" "$dir")
    total=$(printf '%s' "$paths" | grep -c . || true)
    [ "$total" -gt 0 ] && { lines+=("permisos de lectura (ACL) de $user en $total rutas"); found=1; }
  fi
  ACL_PATHS[$user]="$paths"
  FOUND[$user]=$found

  if [ "$found" -eq 1 ]; then
    found_any=1
    echo
    echo "$label:"
    for l in "${lines[@]}"; do echo "- $l"; done
    if have fail2ban-client && fail2ban-client status "$jail" >/dev/null 2>&1; then
      banned=$(fail2ban-client status "$jail" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p')
      [ -n "$banned" ] && echo "  IPs bloqueadas desde el panel que quedaran desbloqueadas: $banned"
    fi
  fi
done

if [ "$found_any" -eq 0 ]; then
  echo
  echo "No hay nada del agente instalado en este host."
  if [ "$DRY_RUN" -eq 0 ]; then
    for entry in "${INSTALLS[@]}"; do
      IFS='|' read -r _ _ _ _ _ _ _ self <<<"$entry"
      [ -f "$self" ] && rm -f "$self"
    done
  fi
  exit 0
fi

if [ "$DRY_RUN" -eq 0 ] && [ "$ASSUME_YES" -eq 0 ]; then
  echo
  read -r -p "Escribe QUITAR para desinstalar el agente: " answer
  [ "$answer" = "QUITAR" ] || { echo "Cancelado."; exit 1; }
fi

restart_f2b=0
for entry in "${INSTALLS[@]}"; do
  IFS='|' read -r label dir service user sudoers jail f2blog self <<<"$entry"
  [ "${FOUND[$user]}" -eq 1 ] || continue
  echo
  echo "== $label"

  echo "1/6 Servicio"
  # Actualizacion automatica (temporizador, comando, configuracion y estado).
  if [ -f "/etc/systemd/system/$service-update.timer" ]; then
    have systemctl && run systemctl disable --now "$service-update.timer"
    run rm -f "/etc/systemd/system/$service-update.timer" "/etc/systemd/system/$service-update.service"       "/usr/local/sbin/$service-update" "/etc/default/$service-update"
    run rm -rf "/var/lib/$service-update"
  fi
  if [ -f "/etc/systemd/system/$service.service" ]; then
    have systemctl && run systemctl disable --now "$service"
    run rm -f "/etc/systemd/system/$service.service"
    have systemctl && run systemctl daemon-reload
  else
    echo "  (no esta)"
  fi

  echo "2/6 Jail $jail de fail2ban"
  if [ -f "/etc/fail2ban/jail.d/$jail.conf" ] || [ -f "/etc/fail2ban/filter.d/$jail.conf" ]; then
    run rm -f "/etc/fail2ban/jail.d/$jail.conf" "/etc/fail2ban/filter.d/$jail.conf" "$f2blog"
    restart_f2b=1
  else
    echo "  (no esta)"
  fi

  echo "3/6 Permisos de lectura (ACL)"
  [ -z "${ACL_PATHS[$user]}" ] && echo "  (ninguno)"
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    if [ -d "$p" ]; then
      # La carpeta y todo lo de adentro de una vez: la entrada de acceso
      # (archivos y carpetas) y la entrada por defecto (solo carpetas).
      run setfacl -R -x "u:$user" "$p"
      run find "$p" -xdev -type d -exec setfacl -x "d:u:$user" {} +
    else
      run setfacl -x "u:$user" "$p"
    fi
  done <<<"${ACL_PATHS[$user]}"

  echo "4/6 Sudoers"
  if [ -f "$sudoers" ]; then
    run rm -f "$sudoers"
  else
    echo "  (no esta)"
  fi

  echo "5/6 Usuario $user"
  if id -u "$user" >/dev/null 2>&1; then
    # Por si quedo algun proceso suyo (el servicio ya se detuvo).
    have pkill && run pkill -u "$user"
    run userdel "$user"
    getent group "$user" >/dev/null 2>&1 && run groupdel "$user"
  else
    echo "  (no esta)"
  fi

  echo "6/6 Archivos del agente"
  if [ -d "$dir" ]; then
    run rm -rf "$dir"
  else
    echo "  (no estan)"
  fi
  # Hasta donde leyo cada log (/var/lib/shinji-soc-agent).
  [ -d "/var/lib/$service" ] && run rm -rf "/var/lib/$service"
done

# Reiniciar fail2ban saca los jails borrados y sus bloqueos; el resto de
# los jails sigue igual.
if [ "$restart_f2b" -eq 1 ] && have systemctl && systemctl is-active --quiet fail2ban; then
  echo
  run systemctl restart fail2ban
fi

echo
if [ "$DRY_RUN" -eq 1 ]; then
  echo "Simulacion terminada: no se cambio nada."
else
  for entry in "${INSTALLS[@]}"; do
    IFS='|' read -r _ _ _ _ _ _ _ self <<<"$entry"
    [ -f "$self" ] && rm -f "$self"
  done
  echo "Agente quitado de $(hostname)."
  echo "Los paquetes (python3-venv, fail2ban, acl, sudo) quedan instalados."
  # El WAF sigue protegiendo los sitios aunque se quite el agente: su
  # comando queda para poder quitarlo despues (shinji-soc-waf desinstalar).
  if [ -d /etc/shinji-soc-waf ]; then
    echo "El WAF sigue activo; para quitarlo: sudo shinji-soc-waf desinstalar"
  else
    rm -f /usr/local/sbin/shinji-soc-waf
  fi
  echo "Para borrar tambien el host y su historial del panel: Monitoreo > el host > Eliminar (pide MFA)."
fi
SHINJISOC_EMBED_16_EOF
chmod 755 "/usr/local/sbin/shinji-soc-uninstall"

mkdir -p "$(dirname "/usr/local/sbin/shinji-soc-waf")"
cat > "/usr/local/sbin/shinji-soc-waf" <<'SHINJISOC_EMBED_17_EOF'
#!/usr/bin/env bash
# WAF opcional de Shinji SOC: nginx + ModSecurity + reglas OWASP CRS, con los
# paquetes de Debian. Se pone entre el tunel de Cloudflare y cada aplicacion:
#
#   Cloudflare -> cloudflared -> WAF (127.0.0.1:PUERTO) -> aplicacion
#
# El agente lee lo que el WAF detecta (/var/log/shinji-soc-waf/audit.log) y
# lo manda al panel. Arranca en modo "deteccion": registra sin bloquear.
#
# El instalador del agente lo deja como comando: shinji-soc-waf. Uso (root):
#   shinji-soc-waf instalar
#   shinji-soc-waf agregar NOMBRE PUERTO DESTINO    p. ej.: agregar amp 8081 http://127.0.0.1:8080
#   shinji-soc-waf quitar NOMBRE
#   shinji-soc-waf modo deteccion|bloqueo
#   shinji-soc-waf estado
#   shinji-soc-waf desinstalar
# (sin el agente instalado: sudo bash waf.sh ...)
#
# Variables opcionales para "agregar":
#   ESCUCHAR=127.0.0.1   direccion donde escucha el WAF (0.0.0.0 si cloudflared
#                        corre en un contenedor y no llega a 127.0.0.1)
#   CONFIAR="127.0.0.1 ::1"   desde donde se acepta la cabecera CF-Connecting-IP
#                        con la IP real del visitante (agrega la red del
#                        contenedor de cloudflared si corresponde)

set -euo pipefail

PROG=$(basename "$0")
[ "$PROG" = shinji-soc-waf ] || PROG="bash $0"

CONF_DIR=/etc/shinji-soc-waf
LOG_DIR=/var/log/shinji-soc-waf
NGINX_CONF_D=/etc/nginx/conf.d
CRS_SETUP=/etc/modsecurity/crs/crs-setup.conf
CRS_RULES=/usr/share/modsecurity-crs/rules

die() { echo "Error: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" -eq 0 ] || die "ejecuta con sudo o como root"; }
installed() { [ -f "$CONF_DIR/modsecurity.conf" ]; }
need_installed() { installed || die "el WAF no esta instalado: corre primero '$PROG instalar'"; }

reload_nginx() {
  nginx -t -q 2>/dev/null || { nginx -t; die "la configuracion de nginx no es valida; no se recargo"; }
  if systemctl is-active --quiet nginx; then
    systemctl reload nginx
  else
    systemctl enable --now nginx >/dev/null 2>&1 || systemctl start nginx
  fi
}

current_mode() {
  if grep -q "SecRuleEngine On" "$CONF_DIR/modo.conf" 2>/dev/null; then echo bloqueo; else echo deteccion; fi
}

write_mode() {
  case "$1" in
    deteccion) engine=DetectionOnly ;;
    bloqueo) engine=On ;;
    *) die "modo desconocido: '$1' (usa deteccion o bloqueo)" ;;
  esac
  cat > "$CONF_DIR/modo.conf" <<EOF
# Lo cambia "$PROG modo deteccion|bloqueo".
# DetectionOnly: registra lo que bloquearia, sin bloquear. On: bloquea (403).
SecRuleEngine $engine
EOF
}

cmd_instalar() {
  need_root
  command -v apt-get >/dev/null || die "este script necesita Debian, Ubuntu o Proxmox (apt)"
  had_nginx=0
  dpkg -s nginx >/dev/null 2>&1 && had_nginx=1

  echo "Instalando nginx, ModSecurity y las reglas OWASP CRS..."
  # Que nginx no arranque solo al instalarse: con el sitio por defecto
  # tomaria el puerto 80, que puede estar en uso por otra aplicacion.
  policy_created=0
  if [ ! -e /usr/sbin/policy-rc.d ]; then
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
    chmod +x /usr/sbin/policy-rc.d
    policy_created=1
  fi
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx libnginx-mod-http-modsecurity modsecurity-crs \
    || { [ "$policy_created" = 1 ] && rm -f /usr/sbin/policy-rc.d; die "no se pudieron instalar los paquetes"; }
  [ "$policy_created" = 1 ] && rm -f /usr/sbin/policy-rc.d

  if [ "$had_nginx" = 0 ] && [ -L /etc/nginx/sites-enabled/default ]; then
    # nginx recien instalado para el WAF: sin el sitio de ejemplo del puerto 80.
    rm -f /etc/nginx/sites-enabled/default
  fi
  [ -f "$CRS_SETUP" ] || die "no se encontro $CRS_SETUP (paquete modsecurity-crs)"

  mkdir -p "$CONF_DIR/sitios" "$LOG_DIR"
  [ -f "$CONF_DIR/modo.conf" ] || write_mode deteccion
  [ -f "$CONF_DIR/exclusiones.conf" ] || cat > "$CONF_DIR/exclusiones.conf" <<'EOF'
# Exclusiones propias, para falsos positivos. Se cargan despues de las reglas
# CRS. Ejemplos:
#   SecRuleRemoveById 942100
#   SecRuleUpdateTargetById 942100 "!ARGS:password"
# Despues de editar: shinji-soc-waf modo deteccion   (o bloqueo; recarga nginx)
EOF

  cat > "$CONF_DIR/modsecurity.conf" <<EOF
# Generado por waf.sh: se reescribe al reinstalar. Los cambios propios van en
# exclusiones.conf; el modo, con "$PROG modo".
Include $CONF_DIR/modo.conf

SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" \\
  "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" \\
  "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 131072
# Un archivo subido mas grande se revisa solo en parte, sin rechazarlo.
SecRequestBodyLimitAction ProcessPartial
SecRequestBodyJsonDepthLimit 512
SecArgumentsLimit 1000
SecRule &ARGS "@ge 1000" \\
  "id:200007,phase:2,t:none,log,deny,status:400,msg:'Failed to fully parse request body due to large argument count',severity:2"
SecRule REQBODY_ERROR "!@eq 0" \\
  "id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%{reqbody_error_msg}',severity:2"
SecRule MULTIPART_UNMATCHED_BOUNDARY "@eq 1" \\
  "id:200004,phase:2,t:none,log,deny,msg:'Multipart parser detected a possible unmatched boundary.'"
SecPcreMatchLimit 1000
SecPcreMatchLimitRecursion 1000

# Sin revisar las respuestas: no retrasa descargas, WebSockets ni eventos en
# vivo de las aplicaciones.
SecResponseBodyAccess Off

SecTmpDir /tmp/
SecDataDir /tmp/
SecArgumentSeparator &
SecCookieFormat 0
SecUnicodeMapFile /etc/nginx/unicode.mapping 20127
SecStatusEngine Off

# Registro de lo detectado, una linea JSON por peticion. Sin cuerpos (pueden
# llevar contrasenas): cabecera, peticion y reglas que coincidieron.
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?!)"
SecAuditLogParts ABHZ
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLog $LOG_DIR/audit.log

# Reglas OWASP CRS (paquete modsecurity-crs), nivel de paranoia 1.
Include $CRS_SETUP
Include $CRS_RULES/*.conf
Include $CONF_DIR/exclusiones.conf
EOF

  cat > "$NGINX_CONF_D/shinji-soc-waf.conf" <<'EOF'
# WAF de Shinji SOC (waf.sh). Los sitios estan en /etc/shinji-soc-waf/sitios.
map $http_upgrade $shinji_waf_connection {
    default upgrade;
    ''      close;
}
map $http_x_forwarded_proto $shinji_waf_proto {
    default $http_x_forwarded_proto;
    ''      $scheme;
}
include /etc/shinji-soc-waf/sitios/*.conf;
EOF

  # El registro lo escribe nginx (www-data); el agente lo lee por el grupo adm.
  touch "$LOG_DIR/audit.log"
  chown www-data:adm "$LOG_DIR" "$LOG_DIR/audit.log"
  chmod 2750 "$LOG_DIR"
  chmod 0640 "$LOG_DIR/audit.log"

  cat > /etc/logrotate.d/shinji-soc-waf <<EOF
$LOG_DIR/audit.log {
    daily
    rotate 7
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
EOF

  reload_nginx
  echo
  echo "WAF instalado en modo $(current_mode)."
  echo "Siguiente paso: $PROG agregar NOMBRE PUERTO DESTINO   (ver '$PROG' sin argumentos)"
}

validate_name() { [[ "$1" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || die "nombre invalido: usa minusculas, numeros y guiones (max. 32)"; }

cmd_agregar() {
  need_root; need_installed
  [ $# -eq 3 ] || die "uso: $PROG agregar NOMBRE PUERTO DESTINO   (p. ej. agregar amp 8081 http://127.0.0.1:8080)"
  name=$1 port=$2 dest=$3
  validate_name "$name"
  [[ "$port" =~ ^[0-9]{2,5}$ ]] && [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || die "puerto invalido: usa uno entre 1024 y 65535"
  re_dest='^https?://[][A-Za-z0-9.:_-]+/?$'
  [[ "$dest" =~ $re_dest ]] || die "destino invalido: usa algo como http://127.0.0.1:8080"
  listen=${ESCUCHAR:-127.0.0.1}
  [[ "$listen" =~ ^[0-9a-fA-F.:]+$ ]] || die "ESCUCHAR invalido: '$listen'"
  [[ "$listen" == *:* && "$listen" != \[* ]] && listen="[$listen]"
  trusted=${CONFIAR:-127.0.0.1 ::1}
  real_ip_lines=""
  for net in $trusted; do
    [[ "$net" =~ ^[0-9a-fA-F.:/]+$ ]] || die "CONFIAR invalido: '$net'"
    real_ip_lines+="    set_real_ip_from $net;"$'\n'
  done
  if ss -Hltn "sport = :$port" 2>/dev/null | grep -q . && [ ! -f "$CONF_DIR/sitios/$name.conf" ]; then
    die "el puerto $port ya esta en uso"
  fi

  cat > "$CONF_DIR/sitios/$name.conf" <<EOF
# Sitio "$name" del WAF de Shinji SOC: $listen:$port -> $dest
server {
    listen $listen:$port;
    server_name _;

    modsecurity on;
    modsecurity_rules_file $CONF_DIR/modsecurity.conf;

    # IP real del visitante: la manda Cloudflare y solo se acepta si la
    # peticion llega desde cloudflared (CONFIAR).
$real_ip_lines    real_ip_header CF-Connecting-IP;

    # Log de acceso con la IP real: el agente lo encuentra solo y lo usa
    # para detectar escaneos y fuerza bruta.
    access_log /var/log/nginx/shinji-waf-$name.access.log combined;
    error_log /var/log/nginx/shinji-waf-$name.error.log warn;

    client_max_body_size 0;

    location / {
        proxy_pass $dest;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$shinji_waf_connection;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$shinji_waf_proto;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_request_buffering off;
    }
}
EOF
  if ! nginx -t -q 2>/dev/null; then
    nginx -t || true
    rm -f "$CONF_DIR/sitios/$name.conf"
    die "nginx no acepto el sitio; no se agrego"
  fi
  reload_nginx
  echo "Sitio '$name' agregado: $listen:$port -> $dest (modo $(current_mode))."
  echo "En Cloudflare, en tu tunel, pestana Routes: edita la Published application de esa"
  echo "aplicacion y cambia Service URL a http://${listen/0.0.0.0/IP_DE_ESTE_SERVIDOR}:$port"
}

cmd_quitar() {
  need_root; need_installed
  [ $# -eq 1 ] || die "uso: $PROG quitar NOMBRE"
  validate_name "$1"
  [ -f "$CONF_DIR/sitios/$1.conf" ] || die "no existe el sitio '$1'"
  rm -f "$CONF_DIR/sitios/$1.conf"
  reload_nginx
  echo "Sitio '$1' quitado. En Cloudflare, vuelve a poner la Service URL de la aplicacion."
}

cmd_modo() {
  need_root; need_installed
  [ $# -eq 1 ] || die "uso: $PROG modo deteccion|bloqueo"
  write_mode "$1"
  reload_nginx
  echo "Modo del WAF: $(current_mode)."
}

cmd_estado() {
  need_installed
  echo "Modo: $(current_mode)"
  echo "nginx: $(systemctl is-active nginx 2>/dev/null || true)"
  echo "Sitios:"
  found=0
  for f in "$CONF_DIR"/sitios/*.conf; do
    [ -e "$f" ] || continue
    found=1
    echo "  $(basename "$f" .conf): $(sed -n 's/^# Sitio "[^"]*" del WAF de Shinji SOC: //p' "$f")"
  done
  [ "$found" = 1 ] || echo "  (ninguno)"
  echo "Registro: $LOG_DIR/audit.log ($(wc -l < "$LOG_DIR/audit.log" 2>/dev/null || echo 0) lineas)"
}

cmd_desinstalar() {
  need_root
  rm -f "$NGINX_CONF_D/shinji-soc-waf.conf" /etc/logrotate.d/shinji-soc-waf
  rm -rf "$CONF_DIR"
  if command -v nginx >/dev/null && nginx -t -q 2>/dev/null; then
    systemctl reload nginx 2>/dev/null || true
  fi
  echo "WAF quitado (configuracion de Shinji SOC). Quedan los registros en $LOG_DIR y los paquetes."
  echo "En Cloudflare, vuelve a poner la Service URL de cada aplicacion (sin el WAF)."
  echo "Para borrar tambien los paquetes: apt-get remove nginx libnginx-mod-http-modsecurity modsecurity-crs"
}

case "${1:-}" in
  instalar) shift; cmd_instalar "$@" ;;
  agregar) shift; cmd_agregar "$@" ;;
  quitar) shift; cmd_quitar "$@" ;;
  modo) shift; cmd_modo "$@" ;;
  estado) shift; cmd_estado "$@" ;;
  desinstalar) shift; cmd_desinstalar "$@" ;;
  *) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
SHINJISOC_EMBED_17_EOF
chmod 755 "/usr/local/sbin/shinji-soc-waf"

mkdir -p "$(dirname "/usr/local/sbin/shinji-soc-agent-update")"
cat > "/usr/local/sbin/shinji-soc-agent-update" <<'SHINJISOC_EMBED_18_EOF'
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
SHINJISOC_EMBED_18_EOF
chmod 755 "/usr/local/sbin/shinji-soc-agent-update"

mkdir -p "$(dirname "/etc/systemd/system/shinji-soc-agent-update.service")"
cat > "/etc/systemd/system/shinji-soc-agent-update.service" <<'SHINJISOC_EMBED_19_EOF'
[Unit]
Description=Shinji SOC - actualizacion del agente desde GitHub
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/shinji-soc-agent-update --revisar
TimeoutStartSec=30min
SHINJISOC_EMBED_19_EOF

mkdir -p "$(dirname "/etc/systemd/system/shinji-soc-agent-update.timer")"
cat > "/etc/systemd/system/shinji-soc-agent-update.timer" <<'SHINJISOC_EMBED_20_EOF'
[Unit]
Description=Shinji SOC - revisar cada hora si hay una version nueva del agente

[Timer]
OnCalendar=hourly
# Al azar, para que los servidores no se actualicen todos a la vez.
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
SHINJISOC_EMBED_20_EOF

if [[ ! -f "$INSTALL_DIR/config.yaml" ]]; then
mkdir -p "$(dirname "$INSTALL_DIR/config.yaml")"
cat > "$INSTALL_DIR/config.yaml" <<'SHINJISOC_EMBED_21_EOF'
# Copiar a config.yaml y completar con los datos reales del host.
server_url: "http://TU_SERVIDOR:8000"
api_key: "LA_API_KEY_DEL_HOST"

metrics_interval_seconds: 15

# El agente se autodescubre al arrancar (ver discovery.py): sistema
# operativo, servicios corriendo, puertos en escucha, y a partir de eso
# detecta que logs de servidor web y que cuentas de servicio tiene
# sentido vigilar EN ESTE HOST. No hace falta completar log_paths ni
# process_watch.service_users a mano -- dejalos vacios (como abajo) para
# que se autodetecten. Si los completas, lo que pongas aca gana siempre
# sobre lo autodetectado (por si el setup es no estandar).
log_paths: []

process_watch:
  interval_seconds: 10
  service_users: []

# Inventario de paquetes (dpkg) para el escaneo diario de vulnerabilidades
# en el servidor (OSV.dev). 86400s = 1 vez al dia.
inventory_interval_seconds: 86400

# Repetir el autodescubrimiento (por si se instala un servicio nuevo
# despues) y reenviar el informe de sistema. 86400s = 1 vez al dia.
discovery_interval_seconds: 86400

command_poll_interval_seconds: 10

# Conexiones activas (puertos en escucha y salidas a IPs publicas), sin
# capturar paquetes: ver conn_watch.py. El servidor avisa de puertos nuevos,
# salidas raras de cuentas de servicio y conexiones a redes maliciosas.
connections:
  enabled: true
  interval_seconds: 60

# Nombre del jail de fail2ban usado para bloqueos manuales (ver
# agent/fail2ban/jail.d/shinjisoc.conf).
fail2ban_jail: shinjisoc
SHINJISOC_EMBED_21_EOF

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
mkdir -p "$(dirname "/etc/fail2ban/filter.d/shinjisoc.conf")"
cat > "/etc/fail2ban/filter.d/shinjisoc.conf" <<'SHINJISOC_EMBED_22_EOF'
[Definition]
# Este filtro nunca matchea nada a proposito: el jail "shinjisoc" solo se
# usa para bloqueos MANUALES disparados desde el panel
# (fail2ban-client set shinjisoc banip/unbanip <ip>), no para deteccion
# automatica via fail2ban mismo (eso lo hace el motor IDS del servidor).
# fail2ban exige <HOST> en todo failregex: sin el rechaza la configuracion
# ("No failure-id group") y no arranca ningun jail, ni el sshd de Debian.
# El archivo que lee el jail esta siempre vacio, asi que nunca coincide.
failregex = ^SHINJISOC_NUNCA_MATCHEA_ESTO <HOST>$
ignoreregex =
SHINJISOC_EMBED_22_EOF

mkdir -p "$(dirname "/etc/fail2ban/jail.d/shinjisoc.conf")"
cat > "/etc/fail2ban/jail.d/shinjisoc.conf" <<'SHINJISOC_EMBED_23_EOF'
# logpath: archivo propio y vacio (lo crea install.sh). El filtro nunca
# matchea: este jail solo recibe bloqueos desde el panel.
# bantime: tope de 1 semana. Cada bloqueo tiene su duracion (5 min a 1
# semana) y el panel manda el desbloqueo al vencer; si el panel no responde,
# fail2ban suelta la IP igual a la semana.
[shinjisoc]
enabled = true
filter = shinjisoc
logpath = /var/log/shinji-soc-fail2ban.log
backend = polling
maxretry = 999999
findtime = 86400
bantime = 604800
action = %(action_)s
SHINJISOC_EMBED_23_EOF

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
mkdir -p "$(dirname "/etc/sudoers.d/shinji-soc-agent")"
cat > "/etc/sudoers.d/shinji-soc-agent" <<'SHINJISOC_EMBED_24_EOF'

Cmnd_Alias SHINJISOC_CMDS = /usr/bin/fail2ban-client set * banip *, \
                              /usr/bin/fail2ban-client set * unbanip *, \
                              /opt/shinji-soc-agent/kill_process.sh *, \
                              /opt/shinji-soc-agent/grant_log_access.sh *, \
                              /usr/bin/ss -tunapH, \
                              /usr/local/sbin/shinji-soc-waf modo deteccion, \
                              /usr/local/sbin/shinji-soc-waf modo bloqueo

shinji-soc ALL=(root) NOPASSWD: SHINJISOC_CMDS
SHINJISOC_EMBED_24_EOF
chmod 440 "/etc/sudoers.d/shinji-soc-agent"

visudo -c -f /etc/sudoers.d/shinji-soc-agent
mkdir -p "$(dirname "/etc/systemd/system/shinji-soc-agent.service")"
cat > "/etc/systemd/system/shinji-soc-agent.service" <<'SHINJISOC_EMBED_25_EOF'
[Unit]
Description=Shinji SOC - agente de monitoreo
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/shinji-soc-agent
EnvironmentFile=-/opt/shinji-soc-agent/.env
# Lo que el agente escribe (hasta donde leyo cada log) va en
# /var/lib/shinji-soc-agent; sus archivos en /opt son de root y solo los lee.
StateDirectory=shinji-soc-agent
Environment=SHINJI_SOC_LOG_STATE=/var/lib/shinji-soc-agent/log_state.json
Environment=SHINJI_SOC_AUTH_STATE=/var/lib/shinji-soc-agent/auth_state.json
Environment=SHINJI_SOC_WAF_STATE=/var/lib/shinji-soc-agent/waf_state.json
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/opt/shinji-soc-agent/.venv/bin/python /opt/shinji-soc-agent/main.py
Restart=on-failure
RestartSec=5
User=shinji-soc
Group=shinji-soc

[Install]
WantedBy=multi-user.target
SHINJISOC_EMBED_25_EOF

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
