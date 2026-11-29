"""Quien abrio un puerto o una conexion, y los procesos conocidos.

El agente manda, con cada puerto en escucha y cada conexion saliente, el
contexto del proceso (agent/proc_context.py): el servicio de systemd o la
sesion que lo lanzo, el usuario que habia iniciado sesion, el paquete Debian
del programa y la cadena de procesos padre. Con eso:

- se calculan en codigo senales de intrusion y de proceso legitimo, que la
  IA recibe como hechos (el modelo local no las deduce bien solo: ver
  ids._process_signals);
- se arma un texto corto de "quien lo hizo" para el panel y la notificacion;
- se aplican las reglas de procesos conocidos: un programa que el admin marco
  como "normalmente abre puertos" deja sus eventos como "info" en el
  historial, sin notificacion ni IA. Una regla nunca tapa una senal de
  intrusion, y no se aceptan reglas para shells o herramientas de red.
"""

import re

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.security import KnownProcess

RULE_KINDS = ("new_listener", "service_outbound")
# Un shell o una herramienta de red con un puerto o una conexion es lo que
# usa una bind/reverse shell: nunca se marcan como conocidos.
SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox",
          "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "telnet"}
# Interpretes: muchas apps legitimas (node, python) son esto, pero tambien
# una puerta trasera. La regla exige fijar tambien el usuario.
_INTERPRETER = re.compile(r"^(python[0-9.]*|perl[0-9.]*|php[0-9.]*|ruby[0-9.]*|node|nodejs|lua[0-9.]*)$")
_WEB_SERVER = re.compile(r"nginx|apache2?|httpd|php-fpm|uwsgi|gunicorn|tomcat|lighttpd|caddy", re.IGNORECASE)
_DOWNLOAD_EXEC = re.compile(r"(curl|wget)\b[^|;]*\|\s*(ba|da|z)?sh\b|base64\s+-d[^|]*\|\s*(ba)?sh", re.IGNORECASE)
_REVERSE_SHELL = re.compile(r"/dev/tcp/|\bnc\b.*\s-e\s|\bncat\b.*\s-e\s|socat\b.*exec|\bpty\.spawn\b", re.IGNORECASE)
_TEMP_DIR = re.compile(r"^(/tmp/|/var/tmp/|/dev/shm/|/run/user/\d+/)")
LOOPBACK = {"127.0.0.1", "::1"}


def process_name(detail: dict) -> str:
    name = str(detail.get("process") or "").strip()
    if not name:
        program = str((detail.get("context") or {}).get("program") or detail.get("cmdline") or "")
        name = program.split(" ", 1)[0].rsplit("/", 1)[-1]
    return name[:64]


def is_shell(name: str) -> bool:
    return name.lower() in SHELLS


def is_interpreter(name: str) -> bool:
    return bool(_INTERPRETER.match(name.lower()))


def signals(kind: str, detail: dict) -> tuple[list[str], list[str]]:
    """(senales de intrusion, senales de proceso legitimo)."""
    ctx = detail.get("context") or {}
    name = process_name(detail)
    cmdline = str(detail.get("cmdline") or "")
    program = str(ctx.get("program") or cmdline.split(" ", 1)[0])
    parents = ctx.get("parents") or []
    what = "el puerto" if kind == "new_listener" else "la conexion"
    bad: list[str] = []
    good: list[str] = []

    if is_shell(name):
        bad.append(f"{what} lo tiene un shell o una herramienta de red ({name}): es lo que usa una puerta trasera")
    if _REVERSE_SHELL.search(cmdline):
        bad.append("el comando abre una shell conectada a otra maquina")
    if _DOWNLOAD_EXEC.search(cmdline):
        bad.append("el comando descarga codigo de internet y lo ejecuta")
    if _TEMP_DIR.match(program):
        bad.append(f"el programa corre desde una carpeta temporal ({program[:80]}), donde suelen quedar los "
                   "programas que descarga un intruso")
    if is_shell(name) or is_interpreter(name):
        web = next((p for p in parents if _WEB_SERVER.search(f"{p.get('name') or ''} {p.get('cmdline') or ''}")), None)
        if web:
            bad.append(f"lo lanzo el servidor web o la aplicacion web ({web.get('name')}): tipico de una webshell")

    if not bad:
        if ctx.get("unit") and not ctx.get("session_user"):
            good.append(f"lo lanzo el servicio de systemd {ctx['unit']}")
        if ctx.get("package"):
            good.append(f"el programa es del paquete Debian {ctx['package']}")
        if ctx.get("container"):
            good.append(f"corre dentro de un contenedor ({ctx['container']})")
        if kind == "new_listener" and str(detail.get("address") or "") in LOOPBACK:
            good.append(f"solo escucha en {detail.get('address')}: accesible solo desde el propio host")
    return bad, good


def severity(kind: str, detail: dict) -> str:
    bad, _ = signals(kind, detail)
    return "critical" if bad else "warning"


def chain_text(detail: dict) -> str:
    """systemd > sshd > bash > python3"""
    ctx = detail.get("context") or {}
    names = [str(p.get("name") or "?") for p in reversed(ctx.get("parents") or [])]
    return " > ".join(names + [process_name(detail) or "?"])


def who_text(detail: dict) -> str:
    """Quien lo hizo, en una frase para el panel, la IA y la notificacion."""
    ctx = detail.get("context")
    name = process_name(detail)
    user = detail.get("user")
    if not name and not ctx:
        return ("No se sabe que proceso fue: el agente no pudo verlo (le falta el permiso de sudo para ss, o es "
                "una version anterior del agente)" + (f"; el socket es de la cuenta {user}" if user else "") + ".")
    text = f"Programa {name or '?'}" + (f" de la cuenta {user}" if user else "")
    if not ctx:
        return text + "."
    origin = []
    if ctx.get("session_user"):
        origin.append(f"abierto a mano desde una sesion (SSH o consola) del usuario {ctx['session_user']}")
    elif ctx.get("unit"):
        origin.append(f"lanzado por el servicio de systemd {ctx['unit']}")
    if ctx.get("login_user") and ctx.get("login_user") != ctx.get("session_user"):
        origin.append(f"quien habia iniciado sesion era {ctx['login_user']}")
    if ctx.get("container"):
        origin.append(f"dentro del contenedor {ctx['container']}")
    if ctx.get("package"):
        origin.append(f"paquete {ctx['package']}")
    if ctx.get("parents"):
        origin.append(f"cadena de procesos: {chain_text(detail)}")
    return text + (", " + "; ".join(origin) if origin else "") + "."


def check_rule(process: str, match_user: bool) -> None:
    """ValueError si no se puede marcar este programa como conocido."""
    if not process:
        raise ValueError("No se sabe que programa fue: no se puede marcar como conocido")
    if is_shell(process):
        raise ValueError(f"{process} es un shell o una herramienta de red: nunca se marca como conocido")
    if is_interpreter(process) and not match_user:
        raise ValueError(f"{process} es un interprete: la regla tiene que fijar tambien el usuario")


def rule_matches(rule: KnownProcess, host_id, kind: str, detail: dict) -> bool:
    ctx = detail.get("context") or {}
    return (rule.kind == kind
            and (rule.host_id is None or str(rule.host_id) == str(host_id))
            and rule.process == process_name(detail)
            and (rule.user is None or rule.user == detail.get("user"))
            and (rule.unit is None or rule.unit == ctx.get("unit")))


async def find_rule(session: AsyncSession, host_id, kind: str, detail: dict) -> KnownProcess | None:
    """La regla que cubre este evento, o None. Con senales de intrusion no
    aplica ninguna: un programa conocido tambien puede estar comprometido."""
    if kind not in RULE_KINDS:
        return None
    bad, _ = signals(kind, detail)
    if bad:
        return None
    rows = (await session.execute(select(KnownProcess).where(
        KnownProcess.kind == kind, KnownProcess.process == process_name(detail),
        or_(KnownProcess.host_id.is_(None), KnownProcess.host_id == host_id),
    ))).scalars().all()
    return next((r for r in rows if rule_matches(r, host_id, kind, detail)), None)


def rule_text(rule: KnownProcess) -> str:
    parts = [rule.process]
    if rule.user:
        parts.append(f"cuenta {rule.user}")
    if rule.unit:
        parts.append(f"servicio {rule.unit}")
    return ", ".join(parts)
