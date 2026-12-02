"""Eventos del sistema y correlacion entre fuentes.

El agente lee del journal (o de auth.log) ademas de los logins: fallos de
sudo y su, cuentas nuevas, usuarios agregados a grupos y servicios de
systemd que fallan (agent/auth_watch.py). Aca se convierten en eventos.

Correlacion: un evento cobra otro sentido con lo que paso antes en otra
fuente.
- Login exitoso (SSH o Proxmox) desde una IP que en las ultimas 24 horas
  ataco la web (WAF, rutas de escaner o protegidas) en cualquier host:
  "correlated_login", critico.
- Cuenta nueva o usuario agregado a un grupo con privilegios en la hora
  siguiente a un login sospechoso en ese host (login despues de fallos o
  correlacionado): sube a critico y queda anotado.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import Host
from app.models.security import AttackHit, SecurityEvent
from app.schemas.logs import SystemEventIn

SYSTEM_KINDS = {"sudo_failure", "su_failure", "user_created", "privilege_granted", "service_failed"}
# Grupos que dan root o algo equivalente (leer discos, logs o el socket de
# Docker/LXD alcanza para escalar).
PRIVILEGED_GROUPS = {"sudo", "wheel", "admin", "root", "adm", "shadow", "disk", "docker", "lxd", "libvirt"}
WEB_ATTACK_KINDS = ("path_scan", "protected_path", "waf_attack", "brute_force")
SUSPICIOUS_LOGIN_KINDS = ("login_after_failures", "correlated_login")
WEB_HISTORY_HOURS = 24
ESCALATION_WINDOW = timedelta(hours=1)
_SUDO_DENIED = ("NOT in sudoers", "NOT authorized", "not allowed")


def source_for(entry: SystemEventIn) -> str:
    """"Origen" del evento: no hay IP; identifica al usuario o servicio
    para no repetir eventos abiertos iguales."""
    who = entry.target if entry.kind == "service_failed" else entry.user
    return f"local:{entry.kind}/{who or '?'}"[:64]


def classify(entry: SystemEventIn) -> tuple[str, str, dict] | None:
    """(tipo de evento, severidad, detalle) o None si no amerita evento."""
    detail = {"user": entry.user, "target": entry.target, "info": entry.detail}
    if entry.kind == "sudo_failure":
        denied = any(text in (entry.detail or "") for text in _SUDO_DENIED)
        return "sudo_failure", "critical" if denied else "warning", {**detail, "sin_permiso": denied}
    if entry.kind == "su_failure":
        return "su_failure", "warning", detail
    if entry.kind == "user_created":
        uid0 = (entry.detail or "").startswith("UID 0,") or entry.detail == "UID 0"
        return "user_created", "critical" if uid0 else "warning", {**detail, "uid_0": uid0}
    if entry.kind == "group_added":
        if (entry.target or "").lower() not in PRIVILEGED_GROUPS:
            return None
        return "privilege_granted", "critical", detail
    if entry.kind == "service_failed":
        return "service_failed", "warning", detail
    return None


async def _open(session, host_id, kind: str, source: str) -> SecurityEvent | None:
    return (await session.execute(select(SecurityEvent).where(
        SecurityEvent.host_id == host_id, SecurityEvent.kind == kind, SecurityEvent.source_ip == source,
        SecurityEvent.status == "open"))).scalar_one_or_none()


async def recent_suspicious_login(session, host_id, before: datetime) -> SecurityEvent | None:
    return (await session.execute(select(SecurityEvent).where(
        SecurityEvent.host_id == host_id, SecurityEvent.kind.in_(SUSPICIOUS_LOGIN_KINDS),
        SecurityEvent.created_at >= before - ESCALATION_WINDOW, SecurityEvent.created_at <= before + timedelta(minutes=1),
    ).order_by(SecurityEvent.created_at.desc()).limit(1))).scalar_one_or_none()


def escalation_text(login: SecurityEvent, at: datetime) -> str:
    from app.services.ids import KIND_LABELS

    minutes = max(0, int((at - login.created_at).total_seconds() // 60))
    return f"{minutes} min despues de un {KIND_LABELS.get(login.kind, login.kind)} desde {login.source_ip}"


async def process_system_events(session: AsyncSession, host: Host, entries: list[SystemEventIn]) -> None:
    from app.services import ids
    from app.services.event_bus import security_events_bus

    now = datetime.now(timezone.utc)
    for entry in entries:
        classified = classify(entry)
        if classified is None:
            continue
        kind, severity, detail = classified
        source = source_for(entry)
        # sudo, su y servicios se repiten: un evento abierto por usuario o
        # servicio que cuenta las veces, sin volver a avisar.
        if kind in ("sudo_failure", "su_failure", "service_failed"):
            event = await _open(session, host.id, kind, source)
            if event is not None:
                d = dict(event.detail or {})
                d["veces"] = int(d.get("veces") or 1) + 1
                d["ultima"] = (entry.ts or now).isoformat()
                if entry.detail:
                    d["info"] = entry.detail
                event.detail = d
                if severity == "critical" and event.severity != "critical":
                    event.severity = "critical"
                await session.commit()
                security_events_bus.publish({"event_id": str(event.id)})
                continue
        if kind in ("user_created", "privilege_granted"):
            login = await recent_suspicious_login(session, host.id, entry.ts or now)
            if login is not None:
                severity = "critical"
                detail["correlacion"] = escalation_text(login, entry.ts or now)
        await ids.create_event(session, host, kind, source, {k: v for k, v in detail.items() if v not in (None, "")},
                               severity=severity, suggested_action=None)


async def web_attack_history(session: AsyncSession, ip: str, now: datetime) -> dict | None:
    """Lo que hizo una IP contra la web en las ultimas 24 horas, en
    cualquier host: intentos del mapa (WAF y rutas) y eventos web."""
    since = now - timedelta(hours=WEB_HISTORY_HOURS)
    hits = dict((await session.execute(
        select(AttackHit.service, func.count()).where(
            AttackHit.ip == ip, AttackHit.ts >= since, AttackHit.service.in_(("WAF", "WEB")))
        .group_by(AttackHit.service))).all())
    kinds = sorted({k for (k,) in (await session.execute(
        select(SecurityEvent.kind).where(
            SecurityEvent.source_ip == ip, SecurityEvent.created_at >= since,
            SecurityEvent.kind.in_(WEB_ATTACK_KINDS)))).all()})
    if not hits and not kinds:
        return None
    return {"peticiones_waf": hits.get("WAF", 0), "rutas_de_escaner": hits.get("WEB", 0), "eventos_web": kinds,
            "horas": WEB_HISTORY_HOURS}


def history_text(history: dict) -> str:
    from app.services.ids import KIND_LABELS

    parts = []
    if history.get("peticiones_waf"):
        parts.append(f"{history['peticiones_waf']} peticiones detectadas por el WAF")
    if history.get("rutas_de_escaner"):
        parts.append(f"{history['rutas_de_escaner']} peticiones a rutas de escaner o protegidas")
    if history.get("eventos_web"):
        parts.append("eventos: " + ", ".join(KIND_LABELS.get(k, k) for k in history["eventos_web"]))
    return "; ".join(parts)
