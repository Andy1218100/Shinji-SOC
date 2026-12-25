"""Configuracion editable desde la pagina /settings.

El .env del proyecto sigue siendo la unica fuente de verdad: la pagina lo
reescribe (montado en el contenedor, ver docker-compose.yml) y ademas
aplica el valor en caliente sobre `settings`, asi no hace falta reiniciar.
Lo usan tambien el servidor MCP de auditoria (AUDIT_API_TOKEN) y
scripts/update_geoip_db.sh (MAXMIND_*), que leen el mismo archivo.

Solo se puede editar lo del catalogo. Quedan afuera a proposito los valores
de infraestructura (POSTGRES_*, DATABASE_URL, OLLAMA_HOST): mal puestos
desde la pagina dejan la plataforma sin base de datos o sin IA, sin forma
de arreglarlo desde la misma pagina.
"""

import io
import ipaddress
import os
import re
import secrets
import tarfile
from dataclasses import dataclass
from pathlib import Path

import httpx

from app.core.config import settings

ENV_FILE = Path(os.environ.get("SHINJI_SOC_ENV_FILE", "/config/.env"))
APPENDED_HEADER = "# Configurado desde la pagina de Shinji SOC"
# Cabecera que escribian las versiones anteriores al cambio de nombre: si ya
# esta en el .env, no se agrega otra.
LEGACY_HEADERS = ("# Configurado desde la pagina de Prox Secure",)


@dataclass(frozen=True)
class Field:
    key: str
    attr: str
    label: str
    group: str
    kind: str  # str | int | bool | choice | secret
    help: str
    choices: tuple[str, ...] = ()
    min: int | None = None
    max: int | None = None
    applies: str = "Inmediato"
    optional: bool = False  # str que puede quedar vacio
    unit: str = ""  # s, h, d (la pagina muestra el equivalente) o un texto corto
    section: str = ""  # subgrupo dentro del grupo (ej. un canal de notificacion)
    choice_labels: tuple[str, ...] = ()  # texto para mostrar de cada choice


UNIT_WORDS = {"s": "segundos", "h": "horas", "d": "dias"}


CATALOG: tuple[Field, ...] = (
    Field("AI_BACKEND", "ai_backend", "Motor de IA", "Inteligencia artificial", "choice",
          "Ollama corre en este servidor, sin enviar datos afuera. Claude usa la API de Anthropic y necesita una API key.",
          choices=("ollama", "claude"), choice_labels=("Ollama, en este servidor", "Claude, por la API de Anthropic"),
          section="Motor"),
    Field("OLLAMA_MODEL", "ollama_model", "Modelo de Ollama", "Inteligencia artificial", "str",
          "Tiene que estar descargado en Ollama (la lista muestra los que hay). En CPU, uno chico como qwen2.5:3b.",
          section="Motor"),
    Field("CLAUDE_MODEL", "claude_model", "Modelo de Claude", "Inteligencia artificial", "str",
          "Solo se usa si el motor es Claude.", section="Motor"),
    Field("ANTHROPIC_API_KEY", "anthropic_api_key", "API key de Anthropic", "Inteligencia artificial", "secret",
          "Solo hace falta para el motor Claude. La auditoria con Claude Code (MCP) no la necesita.",
          section="Motor"),
    Field("AUDIT_API_TOKEN", "audit_api_token", "Token de auditoria (MCP)", "Inteligencia artificial", "secret",
          "Lo usa el servidor MCP de tools/mcp_audit, que lo lee de este mismo .env. Vacio = auditoria apagada.",
          section="Auditoria con Claude Code"),
    Field("MAXMIND_ACCOUNT_ID", "maxmind_account_id", "MaxMind Account ID", "Mapa de ataques (GeoIP)", "str",
          "Cuenta gratuita en maxmind.com/en/geolite2/signup: el Account ID esta arriba a la izquierda de tu cuenta.",
          optional=True),
    Field("MAXMIND_LICENSE_KEY", "maxmind_license_key", "MaxMind License Key", "Mapa de ataques (GeoIP)", "secret",
          "En tu cuenta de MaxMind: Manage License Keys. Despues usa \"Descargar base GeoIP\"."),
    Field("ATTACK_MAP_HOME", "attack_map_home", "Ubicacion de tus servidores", "Mapa de ataques (GeoIP)", "str",
          "Para los arcos del mapa, como latitud,longitud (ej. -33.45,-70.66 es Santiago). Se usa cuando la IP del "
          "host no es publica (detras de NAT o de un tunel). Vacio: el mapa muestra los origenes sin arcos.",
          optional=True),
    Field("NOTIFY_MIN_SEVERITY", "notify_min_severity", "Avisar eventos", "Notificaciones", "choice",
          "Solo criticos: lo grave (fuerza bruta contra root, login tras fallos, webshell). Advertencias: tambien escaneos de rutas, que en un servidor expuesto son constantes.",
          choices=("critical", "warning"), choice_labels=("Solo criticos", "Advertencias y criticos"),
          section="Que avisar"),
    Field("NOTIFY_VULNS", "notify_vulns", "Avisar vulnerabilidades con solucion", "Notificaciones", "bool",
          "Un mensaje por escaneo cuando aparecen CVEs nuevos que ya tienen version corregida (algo para actualizar). Los que no tienen parche no avisan.",
          section="Que avisar"),
    Field("NOTIFY_INCLUDE_IPS", "notify_include_ips", "Incluir IPs de origen", "Notificaciones", "bool",
          "Los mensajes salen a Telegram, ntfy o tu servidor de correo. Apagado, solo dicen \"IP en el panel\" (minimizacion de datos).",
          section="Que avisar"),
    Field("NOTIFY_COOLDOWN_SECONDS", "notify_cooldown_seconds", "Minimo entre avisos iguales", "Notificaciones", "int",
          "Un aviso por tipo de evento y host en este periodo: un ataque sostenido no manda cien mensajes.", min=60, max=86400,
          unit="s", section="Que avisar"),
    Field("TELEGRAM_BOT_TOKEN", "telegram_bot_token", "Telegram: token del bot", "Notificaciones", "secret",
          "Crea un bot hablando con @BotFather en Telegram; te da el token.", section="Telegram"),
    Field("TELEGRAM_CHAT_ID", "telegram_chat_id", "Telegram: chat ID", "Notificaciones", "str",
          "Tu ID numerico (te lo da @userinfobot) o el de un grupo. Escribile algo al bot antes, si no no te puede escribir.",
          optional=True, section="Telegram"),
    Field("NTFY_URL", "ntfy_url", "ntfy: URL del tema", "Notificaciones", "str",
          "Ej. https://ntfy.sh/un-nombre-dificil-de-adivinar (en ntfy.sh publico, quien sepa el tema lee los mensajes) o tu propio servidor ntfy.",
          optional=True, section="ntfy"),
    Field("NTFY_TOKEN", "ntfy_token", "ntfy: token de acceso", "Notificaciones", "secret",
          "Solo si el tema esta protegido (tk_...).", section="ntfy"),
    Field("SMTP_HOST", "smtp_host", "Correo: servidor SMTP", "Notificaciones", "str", "Ej. smtp.gmail.com.", optional=True, section="Correo (SMTP)"),
    Field("SMTP_PORT", "smtp_port", "Correo: puerto", "Notificaciones", "int", "587 con STARTTLS, 465 con TLS directo.", min=1, max=65535, section="Correo (SMTP)"),
    Field("SMTP_STARTTLS", "smtp_starttls", "Correo: usar STARTTLS", "Notificaciones", "bool", "Dejalo activado salvo que tu servidor no lo soporte (en 465 no se usa).", section="Correo (SMTP)"),
    Field("SMTP_USER", "smtp_user", "Correo: usuario", "Notificaciones", "str", "Vacio si el servidor no pide login.", optional=True, section="Correo (SMTP)"),
    Field("SMTP_PASSWORD", "smtp_password", "Correo: contrasena", "Notificaciones", "secret", "En Gmail, una contrasena de aplicacion, no la de la cuenta.", section="Correo (SMTP)"),
    Field("SMTP_FROM", "smtp_from", "Correo: remitente", "Notificaciones", "str", "Direccion desde la que sale el aviso.", optional=True, section="Correo (SMTP)"),
    Field("SMTP_TO", "smtp_to", "Correo: destinatario", "Notificaciones", "str", "A quien le llegan los avisos (varias separadas por coma).", optional=True, section="Correo (SMTP)"),
    Field("IDS_WINDOW_SECONDS", "ids_window_seconds", "Ventana de deteccion", "Deteccion de intrusos", "int",
          "Periodo en el que se cuentan las peticiones de una misma IP.", min=10, max=3600,
          unit="s", section="Peticiones HTTP"),
    Field("IDS_REQUESTS_THRESHOLD", "ids_requests_threshold", "Peticiones para marcar fuerza bruta", "Deteccion de intrusos", "int",
          "Peticiones de una misma IP dentro de la ventana para generar un evento.", min=5, max=100000,
          unit="peticiones", section="Peticiones HTTP"),
    Field("IDS_404_THRESHOLD", "ids_404_threshold", "Errores 404 para marcar escaneo", "Deteccion de intrusos", "int",
          "Respuestas 404 a una misma IP dentro de la ventana para generar un evento.", min=3, max=100000,
          unit="errores", section="Peticiones HTTP"),
    Field("PROTECTED_PATHS", "protected_paths", "Rutas protegidas", "Deteccion de intrusos", "str",
          "Rutas web que nadie de afuera deberia abrir, separadas por coma: cualquier peticion es un evento critico, "
          "con la IP y si el servidor la sirvio. Valen en cualquier nivel (/setup cubre /itop/setup/). "
          "Ej. para iTop: /setup",
          optional=True, section="Peticiones HTTP"),
    Field("SSH_FAIL_THRESHOLD", "ssh_fail_threshold", "Logins fallidos para marcar fuerza bruta", "Deteccion de intrusos", "int",
          "Intentos fallidos de SSH o de la web de Proxmox desde una misma IP, dentro de la ventana de logins.", min=3, max=1000,
          unit="intentos", section="Logins (SSH y web de Proxmox)"),
    Field("SSH_WINDOW_SECONDS", "ssh_window_seconds", "Ventana de logins", "Deteccion de intrusos", "int",
          "Periodo en el que se cuentan los logins fallidos de una misma IP.", min=60, max=86400,
          unit="s", section="Logins (SSH y web de Proxmox)"),
    Field("TRUSTED_PROXIES", "trusted_proxies", "Proxies y tuneles de confianza", "Deteccion de intrusos", "str",
          "IPs o rangos (separados por coma) de tus proxies o tuneles: lo que llega desde ellos no es la IP del visitante. "
          "Cloudflare se reconoce solo. Ej. 127.0.0.0/8, ::1, 172.18.0.0/16 (la red de Docker de un cloudflared en contenedor).",
          optional=True, section="Red"),
    Field("THREAT_INTEL_ENABLED", "threat_intel_enabled", "Listas de redes maliciosas", "Deteccion de intrusos", "bool",
          "Marca las conexiones y ataques que vienen de redes conocidas de spam y cibercrimen (Spamhaus DROP, se descarga una vez al dia).",
          applies="En la proxima descarga (una vez al dia)", section="Red"),
    Field("AUTO_BLOCK_ENABLED", "auto_block_enabled", "Bloquear solo los ataques claros", "Bloqueo de IPs", "bool",
          "Fuerza bruta (SSH, Proxmox o HTTP), escaneos de varias rutas de escaner, rutas protegidas, ataques "
          "criticos del WAF en varias rutas e IPs de listas de redes maliciosas. Nunca un login exitoso ni la IP de "
          "un proxy. Apagado, todo espera tu aprobacion.",
          section="Bloqueo automatico"),
    Field("AUTO_BLOCK_MAX", "auto_block_max", "Duracion maxima automatica", "Bloqueo de IPs", "choice",
          "Cada bloqueo de la misma IP en 30 dias sube un escalon (5 min, 30 min, 1 hora, 6 horas, 24 horas, 3 dias, "
          "1 semana). Solo, el panel no pasa de esta duracion; para mas tiempo lo apruebas tu.",
          choices=("5m", "30m", "1h", "6h", "24h", "3d", "7d"),
          choice_labels=("5 min", "30 min", "1 hora", "6 horas", "24 horas", "3 dias", "1 semana"),
          section="Bloqueo automatico"),
    Field("AUTO_BLOCK_PRIVATE", "auto_block_private", "Tambien IPs privadas", "Bloqueo de IPs", "bool",
          "IPs de red local (192.168.x.x, 10.x.x.x...). Apagado por defecto: un proxy inverso o tu propio equipo "
          "suelen estar en la red local. Para probar en un laboratorio, activalo.",
          section="Bloqueo automatico"),
    Field("ALLOWLIST_PUBLIC_IP", "allowlist_public_ip", "Agregar sola la IP publica de este panel", "Bloqueo de IPs",
          "bool",
          "El panel pregunta su IP publica a api.ipify.org (o icanhazip.com, ifconfig.me) y la mantiene en la lista "
          "blanca: si estas en la misma red que el panel, tu IP queda protegida sin escribirla. Si cambia, la anterior "
          "sale de la lista. Las demas se agregan en Seguridad > Lista blanca.",
          section="Lista blanca"),
    Field("PUBLIC_IP_REFRESH_HOURS", "public_ip_refresh_hours", "Revisar la IP publica cada", "Bloqueo de IPs", "int",
          "Con una IP de casa que cambia sola, menos horas la siguen mas de cerca. Si la consulta falla, reintenta "
          "en 10 minutos.", min=1, max=168, applies="Desde la proxima revision", unit="h", section="Lista blanca"),
    Field("UI_THEME", "ui_theme", "Tema del panel", "Apariencia", "choice",
          "Lo ven todos los usuarios, tambien en la pantalla de inicio de sesion. Evangelion: fondo negro, titulos "
          "en una Mincho gruesa, naranja para lo que se puede tocar y rojo de emergencia para lo critico.",
          choices=("clasico", "evangelion"),
          choice_labels=("Clasico: oscuro, acento azul", "Evangelion: negro, naranja y rojo de emergencia"),
          applies="Al recargar la pagina"),
    Field("VULN_SCAN_INTERVAL_SECONDS", "vuln_scan_interval_seconds", "Escaneo de vulnerabilidades cada", "Escaneos y alertas", "int",
          "Cada cuanto se revisan todos los hosts (ademas de cada inventario nuevo).",
          min=3600, max=604800, applies="Desde el proximo ciclo", unit="s"),
    Field("ALERT_EVAL_INTERVAL_SECONDS", "alert_eval_interval_seconds", "Evaluacion de alertas cada", "Escaneos y alertas", "int",
          "Cada cuanto se comparan las metricas con las reglas de alerta.", min=10, max=3600, applies="Desde el proximo ciclo",
          unit="s"),
    Field("HOST_OFFLINE_SECONDS", "host_offline_seconds", "Host sin reportar tras", "Escaneos y alertas", "int",
          "El agente manda metricas cada 15 s. Si un host pasa este tiempo sin mandar, se avisa como critico y cuenta como caida en la disponibilidad; al volver, otro aviso.",
          min=60, max=86400, applies="Desde el proximo ciclo", unit="s"),
    Field("RETENTION_METRICS_DAYS", "retention_metrics_days", "Metricas", "Retencion de datos", "int",
          "CPU, memoria, disco y red de los hosts. Los graficos llegan hasta 30 dias: con menos, el rango de 30 dias queda incompleto. Despues de 7 dias se guardan comprimidas.",
          min=1, max=3650, applies="En la proxima purga diaria", unit="d"),
    Field("RETENTION_REQUESTS_DAYS", "retention_requests_days", "Peticiones HTTP e intentos de login", "Retencion de datos", "int",
          "El IDS solo usa los ultimos minutos; se guardan unos dias para revisar un incidente.",
          min=1, max=365, applies="En la proxima purga diaria", unit="d"),
    Field("RETENTION_EVENTS_DAYS", "retention_events_days", "Eventos de seguridad cerrados", "Retencion de datos", "int",
          "Eventos aprobados o descartados. Los abiertos no se borran nunca.",
          min=30, max=3650, applies="En la proxima purga diaria", unit="d"),
    Field("RETENTION_RESOLVED_DAYS", "retention_resolved_days", "Alertas, comandos y vulnerabilidades resueltas", "Retencion de datos", "int",
          "Historial de lo que ya se resolvio.", min=7, max=3650, applies="En la proxima purga diaria", unit="d"),
    Field("BACKUP_INTERVAL_HOURS", "backup_interval_hours", "Respaldo cada", "Respaldos", "int",
          "Cada cuanto el contenedor de respaldo guarda una copia de la base en ./backups.", min=1, max=168,
          applies="Desde la proxima revision (30 s)", unit="h"),
    Field("BACKUP_KEEP", "backup_keep", "Respaldos que se conservan", "Respaldos", "int",
          "Se borran los mas viejos. 14 con el intervalo de 24 h = dos semanas.", min=1, max=365,
          applies="En el proximo respaldo", unit="copias"),
    Field("SESSION_MAX_AGE_SECONDS", "session_max_age_seconds", "Duracion de la sesion", "Sesiones y acceso", "int",
          "Despues de este tiempo hay que volver a iniciar sesion.", min=300, max=2592000, unit="s"),
    Field("SESSION_COOKIE_SECURE", "session_cookie_secure", "Cookies solo por HTTPS", "Sesiones y acceso", "bool",
          "Activalo solo si el panel se usa por HTTPS: por HTTP no vas a poder iniciar sesion.",
          applies="Desde el proximo inicio de sesion"),
    Field("LOGIN_MAX_ATTEMPTS", "login_max_attempts", "Intentos de inicio de sesion", "Sesiones y acceso", "int",
          "Intentos fallidos antes de bloquear temporalmente la cuenta.", min=3, max=20, unit="intentos"),
    Field("LOGIN_LOCKOUT_SECONDS", "login_lockout_seconds", "Bloqueo tras fallar", "Sesiones y acceso", "int",
          "Cuanto dura el bloqueo despues de agotar los intentos.", min=60, max=86400, unit="s"),
)
BY_KEY = {f.key: f for f in CATALOG}
# Se generan con un boton, no se escriben a mano.
GENERATED = {"AUDIT_API_TOKEN": 32, "SESSION_SECRET_KEY": 48}
READ_ONLY_KEYS = ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB", "DATABASE_URL", "OLLAMA_HOST", "SERVER_TLS")

_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9_\-.:/@+=,]*$")


def env_file_available() -> bool:
    return ENV_FILE.is_file() and os.access(ENV_FILE, os.W_OK)


def _unquote(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        inner = raw[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\") if raw[0] == '"' else inner
    return raw


def read_env_file() -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            m = _LINE.match(line)
            if m and not line.lstrip().startswith("#"):
                values[m.group(1)] = _unquote(m.group(2))
    except OSError:
        pass
    return values


def _quote(value: str) -> str:
    if _SAFE_VALUE.match(value):
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_env_values(updates: dict[str, str]) -> None:
    """Actualiza las lineas KEY=... existentes (conservando comentarios y
    orden) y agrega al final las que no estaban. Escribe en el mismo archivo
    (no rename): es un bind mount de un solo archivo y no se puede reemplazar."""
    text = ENV_FILE.read_text(encoding="utf-8")
    lines = text.splitlines()
    pending = dict(updates)
    out = []
    for line in lines:
        m = _LINE.match(line)
        if m and not line.lstrip().startswith("#") and m.group(1) in pending:
            key = m.group(1)
            out.append(f"{key}={_quote(pending.pop(key))}")
        elif m and not line.lstrip().startswith("#") and m.group(1) in updates:
            continue  # duplicado de una clave ya escrita: se descarta
        else:
            out.append(line)
    if pending:
        if APPENDED_HEADER not in out and not any(h in out for h in LEGACY_HEADERS):
            out += ["", APPENDED_HEADER]
        out += [f"{k}={_quote(v)}" for k, v in pending.items()]
    content = "\n".join(out) + "\n"
    with open(ENV_FILE, "r+", encoding="utf-8", newline="\n") as fh:
        fh.seek(0)
        fh.write(content)
        fh.truncate()
        fh.flush()
        os.fsync(fh.fileno())


def parse(field: Field, raw) -> object:
    """Valida y convierte lo que llega de la pagina. ValueError con un
    mensaje para mostrar si no sirve."""
    if field.kind == "bool":
        if isinstance(raw, bool):
            return raw
        if str(raw).lower() in ("true", "1", "si", "on"):
            return True
        if str(raw).lower() in ("false", "0", "no", "off", ""):
            return False
        raise ValueError(f"{field.label}: tiene que ser si o no")
    value = "" if raw is None else str(raw).strip()
    if "\n" in value or "\r" in value:
        raise ValueError(f"{field.label}: no puede tener saltos de linea")
    if len(value) > 500:
        raise ValueError(f"{field.label}: demasiado largo")
    if field.kind == "int":
        try:
            number = int(value)
        except ValueError:
            raise ValueError(f"{field.label}: tiene que ser un numero entero") from None
        if field.min is not None and number < field.min or field.max is not None and number > field.max:
            unit = UNIT_WORDS.get(field.unit, field.unit)
            raise ValueError(f"{field.label}: tiene que estar entre {field.min} y {field.max}" + (f" {unit}" if unit else ""))
        return number
    if field.kind == "choice" and value not in field.choices:
        raise ValueError(f"{field.label}: opcion invalida")
    if field.kind == "str" and not field.optional and not value:
        raise ValueError(f"{field.label}: no puede quedar vacio")
    if field.key == "NTFY_URL" and value and not value.startswith(("https://", "http://")):
        raise ValueError(f"{field.label}: tiene que empezar con https://")
    if field.key in ("SMTP_FROM", "SMTP_TO") and value and "@" not in value:
        raise ValueError(f"{field.label}: no parece una direccion de correo")
    if field.key == "MAXMIND_ACCOUNT_ID" and value and not value.isdigit():
        raise ValueError(f"{field.label}: es un numero")
    if field.key == "TRUSTED_PROXIES" and value:
        for item in value.replace(";", ",").replace(" ", ",").split(","):
            try:
                if item.strip():
                    ipaddress.ip_network(item.strip(), strict=False)
            except ValueError:
                raise ValueError(f"{field.label}: '{item.strip()[:60]}' no es una IP ni un rango") from None
    return value


def serialize(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def apply(field: Field, value) -> None:
    setattr(settings, field.attr, value)


def load_from_env_file() -> None:
    """Al arrancar: el .env montado manda sobre las variables de entorno del
    contenedor, que compose fijo al crearlo y pueden estar desactualizadas
    (un cambio desde la pagina no las toca; `docker compose restart` no
    vuelve a leer el env_file)."""
    values = read_env_file()
    for key, raw in values.items():
        field = BY_KEY.get(key)
        if field:
            try:
                apply(field, parse(field, raw) if field.kind != "secret" else raw)
            except ValueError:
                continue
    if values.get("SESSION_SECRET_KEY"):
        settings.session_secret_key = values["SESSION_SECRET_KEY"]


def _source(key: str, file_values: dict) -> str:
    if key in file_values:
        return ".env"
    if key in os.environ:
        return "entorno del contenedor"
    return "valor por defecto"


def public_view() -> dict:
    file_values = read_env_file()
    fields = []
    for f in CATALOG:
        value = getattr(settings, f.attr, None)
        item = {
            "key": f.key, "label": f.label, "group": f.group, "kind": f.kind, "help": f.help,
            "choices": list(f.choices), "choice_labels": list(f.choice_labels or f.choices),
            "min": f.min, "max": f.max, "applies": f.applies, "unit": f.unit, "section": f.section,
            "source": _source(f.key, file_values), "generable": f.key in GENERATED,
        }
        if f.kind == "secret":
            # Nunca se devuelve un secreto al navegador: solo si esta y sus
            # ultimos caracteres para reconocerlo.
            item["configured"] = bool(value)
            item["hint"] = f"termina en {str(value)[-4:]}" if value and len(str(value)) >= 12 else ("configurada" if value else "")
            item["value"] = None
        else:
            item["value"] = value
        fields.append(item)
    return {
        "env_file": str(ENV_FILE),
        "env_file_available": env_file_available(),
        "fields": fields,
        "read_only": list(READ_ONLY_KEYS),
        "geoip": {"configured": os.path.exists(settings.geoip_db_path),
                  "updated": os.path.getmtime(settings.geoip_db_path) if os.path.exists(settings.geoip_db_path) else None},
    }


def update(values: dict) -> list[str]:
    """Valida todo antes de escribir nada. Devuelve las claves cambiadas."""
    parsed = {}
    for key, raw in values.items():
        field = BY_KEY.get(key)
        if field is None:
            raise ValueError(f"{key} no se puede cambiar desde la pagina")
        parsed[key] = (field, raw.strip() if field.kind == "secret" and isinstance(raw, str) else parse(field, raw))
        if field.kind == "secret" and ("\n" in str(raw) or len(str(raw)) > 500):
            raise ValueError(f"{field.label}: valor invalido")

    backend = parsed.get("AI_BACKEND", (None, settings.ai_backend))[1]
    api_key = parsed["ANTHROPIC_API_KEY"][1] if "ANTHROPIC_API_KEY" in parsed else settings.anthropic_api_key
    if backend == "claude" and not api_key:
        raise ValueError("Para usar Claude como motor hace falta la API key de Anthropic")

    write_env_values({k: serialize(v) for k, (_, v) in parsed.items()})
    for _, (field, value) in parsed.items():
        apply(field, value)
    return list(parsed)


def generate(key: str) -> None:
    """Genera un secreto nuevo (token de auditoria o clave de sesion), lo
    guarda en el .env y lo aplica. No se devuelve: el MCP lo lee del .env."""
    if key not in GENERATED:
        raise ValueError(f"{key} no se genera automaticamente")
    value = secrets.token_urlsafe(GENERATED[key])
    write_env_values({key: value})
    if key == "SESSION_SECRET_KEY":
        settings.session_secret_key = value
    else:
        apply(BY_KEY[key], value)


async def ollama_models() -> list[str]:
    async with httpx.AsyncClient(base_url=settings.ollama_host, timeout=10) as client:
        resp = await client.get("/api/tags")
        resp.raise_for_status()
        return sorted(m["name"] for m in resp.json().get("models", []))


async def download_geoip() -> None:
    """Igual que scripts/update_geoip_db.sh, desde el servidor: MaxMind pide
    Account ID + License Key por HTTP Basic Auth."""
    from app.services import geoip

    account = getattr(settings, "maxmind_account_id", None)
    key = settings.maxmind_license_key
    if not account or not key:
        raise ValueError("Primero guarda el Account ID y la License Key de MaxMind")
    async with httpx.AsyncClient(timeout=120, follow_redirects=True) as client:
        resp = await client.get(
            "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz",
            auth=(str(account), str(key)),
        )
    if resp.status_code == 401:
        raise ValueError("MaxMind rechazo el Account ID o la License Key")
    resp.raise_for_status()

    with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tar:
        member = next((m for m in tar.getmembers() if m.isfile() and m.name.endswith("/GeoLite2-City.mmdb")), None)
        if member is None:
            raise ValueError("La descarga de MaxMind no trae GeoLite2-City.mmdb")
        data = tar.extractfile(member).read()

    target = Path(settings.geoip_db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".mmdb.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, target)
    geoip._reader.cache_clear()
