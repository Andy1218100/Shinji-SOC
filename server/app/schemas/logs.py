from datetime import datetime

from pydantic import BaseModel, Field


class LogEntryIn(BaseModel):
    ts: datetime | None = None
    ip: str
    method: str | None = None
    path: str | None = None
    status_code: int | None = None
    user_agent: str | None = None
    # IP real que manda un proxy (CF-Connecting-IP o X-Forwarded-For), si el
    # log la trae. Solo se usa si "ip" es la de un proxy de confianza.
    forwarded_for: str | None = Field(default=None, max_length=200)


class LogBatchIn(BaseModel):
    entries: list[LogEntryIn]


class WafRuleIn(BaseModel):
    id: str = Field(max_length=12)
    msg: str = Field(default="", max_length=160)
    severity: str | None = Field(default=None, max_length=12)
    attack: str | None = Field(default=None, max_length=32)
    data: str | None = Field(default=None, max_length=200)


class WafEntryIn(BaseModel):
    """Una peticion que supero el umbral del WAF (agent/waf_watch.py)."""
    ts: datetime | None = None
    ip: str = Field(max_length=64)
    method: str | None = Field(default=None, max_length=16)
    uri: str | None = Field(default=None, max_length=500)
    host: str | None = Field(default=None, max_length=200)
    status_code: int | None = None
    blocked: bool = False
    score: int | None = None
    rules: list[WafRuleIn] = Field(default_factory=list, max_length=8)


class WafBatchIn(BaseModel):
    mode: str | None = Field(default=None, pattern="^(deteccion|bloqueo)$")
    entries: list[WafEntryIn] = Field(default_factory=list, max_length=1000)


class AuthEventIn(BaseModel):
    ts: datetime | None = None
    service: str = Field(pattern="^(ssh|pve)$")
    outcome: str = Field(pattern="^(failed|accepted|invalid_user)$")
    user: str | None = Field(default=None, max_length=64)
    ip: str = Field(max_length=64)
    method: str | None = Field(default=None, max_length=32)


class AuthEventBatchIn(BaseModel):
    entries: list[AuthEventIn] = Field(max_length=1000)


class SystemEventIn(BaseModel):
    """Evento del sistema leido del journal o de auth.log (agent/auth_watch.py)."""
    ts: datetime | None = None
    kind: str = Field(pattern="^(sudo_failure|su_failure|user_created|group_added|service_failed)$")
    user: str | None = Field(default=None, max_length=64)
    target: str | None = Field(default=None, max_length=128)
    detail: str | None = Field(default=None, max_length=300)


class SystemEventBatchIn(BaseModel):
    entries: list[SystemEventIn] = Field(max_length=500)


class ProcessEventIn(BaseModel):
    ts: datetime | None = None
    user: str
    pid: int
    cmdline: str
    parent_cmdline: str | None = None


class ProcessEventBatchIn(BaseModel):
    events: list[ProcessEventIn]


class PackageIn(BaseModel):
    name: str
    version: str
    # Paquete fuente de Debian (OSV indexa por fuente). Agentes viejos no lo
    # mandan: se usa el binario como fuente, como antes.
    source_name: str | None = None
    source_version: str | None = None


class InventoryIn(BaseModel):
    packages: list[PackageIn]
    debian_release: str | None = None  # VERSION_ID de /etc/os-release, ej. "11"


class ListeningPortIn(BaseModel):
    port: int
    process: str | None = None


class SystemReportIn(BaseModel):
    """Lo que el agente descubre de entrada, antes de arrancar a monitorear
    de forma continua. Se usa para armar el informe de IA y para que el
    propio agente personalice que logs/cuentas de servicio vigila."""

    os_name: str | None = None
    os_version_id: str | None = None
    kernel: str | None = None
    cpu_count: int | None = None
    mem_total_mb: float | None = None
    disk_total_gb: float | None = None
    services: list[str] = []
    listening_ports: list[ListeningPortIn] = []
    log_paths: list[str] = []
    # Logs encontrados que no son de acceso web: no se leen (el IDS solo usa
    # el formato combined). Se informan para que se vea que existen.
    other_log_paths: list[str] = []
    other_log_paths_total: int = 0
    # WAF opcional (agent/waf.sh), si esta instalado en el host.
    waf_mode: str | None = None
    waf_sites: list[str] = []
    # Version del agente (hash del instalador) y ultima revision de la
    # actualizacion automatica (agent/update_agent.sh).
    agent_version: str | None = Field(default=None, max_length=12)
    agent_update: dict | None = None
    # Encontrados por el escaneo de logs pero que el agente no puede leer
    # (unreadable_log_paths) o ni siquiera listar (denied_log_dirs, tipico
    # de apps que guardan todo bajo un directorio con permisos cerrados,
    # ej. ".ampdata" de AMP) -- separado de log_paths para poder avisar
    # del problema en vez de fallar en silencio.
    unreadable_log_paths: list[str] = []
    denied_log_dirs: list[str] = []
    service_accounts: list[str] = []
    # De donde lee el agente los logins SSH/Proxmox: "journal", la ruta de
    # auth.log, o None (no se vigilan). Agentes viejos no lo mandan.
    auth_log_source: str | None = None


class ParentIn(BaseModel):
    pid: int | None = None
    name: str | None = Field(default=None, max_length=64)
    user: str | None = Field(default=None, max_length=64)
    cmdline: str | None = Field(default=None, max_length=300)


class ProcessContextIn(BaseModel):
    """Quien lanzo el proceso (agent/proc_context.py)."""
    unit: str | None = Field(default=None, max_length=128)  # servicio de systemd
    container: str | None = Field(default=None, max_length=64)
    session_user: str | None = Field(default=None, max_length=64)  # sesion SSH/consola de este usuario
    login_user: str | None = Field(default=None, max_length=64)  # quien inicio sesion (sobrevive a sudo)
    started_at: datetime | None = None
    program: str | None = Field(default=None, max_length=200)
    package: str | None = Field(default=None, max_length=64)
    parents: list[ParentIn] = Field(default_factory=list, max_length=6)


class ListenerIn(BaseModel):
    proto: str = Field(pattern="^(tcp|udp)$")
    address: str = Field(max_length=64)
    port: int = Field(ge=0, le=65535)
    user: str | None = Field(default=None, max_length=64)
    process: str | None = Field(default=None, max_length=64)
    pid: int | None = None
    cmdline: str | None = Field(default=None, max_length=1000)
    context: ProcessContextIn | None = None


class OutboundIn(BaseModel):
    proto: str = Field(pattern="^(tcp|udp)$")
    local_port: int = Field(ge=0, le=65535)
    remote_ip: str = Field(max_length=64)
    remote_port: int = Field(ge=0, le=65535)
    user: str | None = Field(default=None, max_length=64)
    service_account: bool = False
    process: str | None = Field(default=None, max_length=64)
    pid: int | None = None
    cmdline: str | None = Field(default=None, max_length=1000)
    context: ProcessContextIn | None = None


class ConnectionsIn(BaseModel):
    """Lo que manda conn_watch.py del agente. listeners va completo (o null
    si no cambio desde el ultimo envio); outbound, solo las conexiones
    salientes nuevas."""
    listeners: list[ListenerIn] | None = Field(default=None, max_length=2000)
    outbound: list[OutboundIn] = Field(default_factory=list, max_length=2000)
