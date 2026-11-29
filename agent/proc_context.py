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
