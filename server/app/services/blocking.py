"""Bloqueos de IP con duracion, escalado y bloqueo automatico.

- Duracion: cada bloqueo vence. fail2ban (jail shinjisoc) mantiene la IP
  bloqueada hasta 1 semana (su bantime, el tope); al vencer el plazo el
  panel le manda al agente el desbloqueo (expire_once, cada ciclo de
  alertas). Si el panel esta caido, la IP sale igual a la semana.
- Escalado: cada bloqueo de la misma IP en los ultimos HISTORY_DAYS dias
  (en cualquier host) sube un escalon de LADDER: 5 min, 30 min, 1 hora...
  hasta 1 semana. El panel propone ese escalon y el admin elige.
- Automatico (AUTO_BLOCK_ENABLED): solo para eventos que son claramente un
  ataque (auto_reason) y solo hasta AUTO_BLOCK_MAX (5 min por defecto).
  Nunca para logins exitosos, IPs de proxies, IPs privadas (salvo
  AUTO_BLOCK_PRIVATE) ni las de AUTO_BLOCK_EXCLUDE.
"""

import ipaddress
import logging
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.host import Host
from app.models.security import BlockedIP, Command, SecurityEvent
from app.services import netlists

logger = logging.getLogger("blocking")

# (clave, segundos, texto). La clave es la que manda el panel.
LADDER = (
    ("5m", 300, "5 min"),
    ("30m", 1800, "30 min"),
    ("1h", 3600, "1 hora"),
    ("6h", 21600, "6 horas"),
    ("24h", 86400, "24 horas"),
    ("3d", 259200, "3 dias"),
    ("7d", 604800, "1 semana"),
)
SECONDS = {key: seconds for key, seconds, _ in LADDER}
LABELS = {key: label for key, _, label in LADDER}
KEYS = tuple(SECONDS)
# bantime del jail shinjisoc (agent/fail2ban/jail.d/shinjisoc.conf).
MAX_SECONDS = SECONDS["7d"]
HISTORY_DAYS = 30
# bantime del jail antes de que los bloqueos tuvieran duracion: los que
# quedaron sin vencimiento ya los solto fail2ban a la hora.
LEGACY_SECONDS = 3600

# Rutas de escaner distintas de una IP, dentro de la ventana del IDS, para
# tomarla como escaner seguro (una sola puede ser un visitante curioso o un
# WordPress propio).
SCAN_PATHS = 3
# Un ataque del WAF es claro con varias peticiones criticas y mas de una
# ruta o tipo de ataque; una regla repetida en una ruta de la app puede ser
# un falso positivo.
WAF_MIN_HITS = 3
# Un login exitoso puede ser del dueno: nunca se bloquea solo.
NEVER_AUTO = {"login_after_failures", "correlated_login"}


def label(key_or_seconds) -> str:
    if isinstance(key_or_seconds, str):
        return LABELS.get(key_or_seconds, key_or_seconds)
    for key, seconds, text in LADDER:
        if seconds == key_or_seconds:
            return text
    minutes = round(int(key_or_seconds) / 60)
    return f"{minutes} min" if minutes < 120 else f"{round(minutes / 60)} horas"


def step(previous: int) -> str:
    """Escalon para el bloqueo numero previous + 1 de una IP."""
    return KEYS[min(max(previous, 0), len(KEYS) - 1)]


def auto_max() -> str:
    key = settings.auto_block_max
    return key if key in SECONDS else "5m"


def auto_step(previous: int) -> str:
    """Escalon del bloqueo automatico: el de la escalera, sin pasar de
    AUTO_BLOCK_MAX."""
    wanted = step(previous)
    return wanted if SECONDS[wanted] <= SECONDS[auto_max()] else auto_max()


def ordinal(n: int) -> str:
    return {1: "1er", 3: "3er"}.get(n, f"{n}o")


async def previous_blocks(session: AsyncSession, ip: str, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    return int((await session.execute(
        select(func.count(BlockedIP.id)).where(
            BlockedIP.ip == ip, BlockedIP.blocked_at >= now - timedelta(days=HISTORY_DAYS))
    )).scalar_one())


async def previous_by_ip(session: AsyncSession, ips: set[str], now: datetime | None = None) -> dict[str, int]:
    if not ips:
        return {}
    now = now or datetime.now(timezone.utc)
    rows = await session.execute(
        select(BlockedIP.ip, func.count(BlockedIP.id)).where(
            BlockedIP.ip.in_(ips), BlockedIP.blocked_at >= now - timedelta(days=HISTORY_DAYS)
        ).group_by(BlockedIP.ip))
    return {ip: int(n) for ip, n in rows.all()}


async def active_block(session: AsyncSession, host_id, ip: str) -> BlockedIP | None:
    return (await session.execute(
        select(BlockedIP).where(BlockedIP.host_id == host_id, BlockedIP.ip == ip, BlockedIP.unblocked_at.is_(None))
        .order_by(BlockedIP.blocked_at.desc()).limit(1)
    )).scalars().first()


async def pending_block(session: AsyncSession, host_id, ip: str) -> bool:
    rows = (await session.execute(
        select(Command).where(Command.host_id == host_id, Command.action == "block_ip", Command.status == "pending")
    )).scalars().all()
    return any((c.payload or {}).get("ip") == ip for c in rows)


def block_command(host_id, ip: str, key: str, *, event_id=None, auto: bool = False, by: str | None = None,
                  previous: int = 0) -> Command:
    # El agente solo usa "ip"; lo demas lo lee el panel al confirmar.
    return Command(host_id=host_id, security_event_id=event_id, action="block_ip",
                   payload={"ip": ip, "duration": key, "seconds": SECONDS[key], "auto": auto,
                            "by": by, "previous": previous})


def extend(blocked: BlockedIP, key: str, now: datetime | None = None) -> datetime:
    """Nuevo vencimiento: desde ahora, sin pasar de 1 semana desde que
    empezo el bloqueo (lo que fail2ban lo mantiene)."""
    now = now or datetime.now(timezone.utc)
    cap = blocked.blocked_at + timedelta(seconds=MAX_SECONDS)
    wanted = min(now + timedelta(seconds=SECONDS[key]), cap)
    if blocked.expires_at is None or wanted > blocked.expires_at:
        blocked.expires_at = wanted
    return blocked.expires_at


async def on_block_done(session: AsyncSession, host: Host, command: Command) -> None:
    """El agente confirmo un block_ip: queda registrado con su vencimiento."""
    payload = command.payload or {}
    ip = payload.get("ip")
    now = datetime.now(timezone.utc)
    key = payload.get("duration") if payload.get("duration") in SECONDS else "1h"
    existing = await active_block(session, host.id, ip)
    if existing is not None:
        extend(existing, key, now)
        return
    who = "automatico" if payload.get("auto") else (payload.get("by") or None)
    reason = f"Bloqueo de {label(key)}"
    if command.security_event_id:
        event = await session.get(SecurityEvent, command.security_event_id)
        if event is not None:
            from app.services.ids import KIND_LABELS

            reason = KIND_LABELS.get(event.kind, event.kind)
            reason = reason[:1].upper() + reason[1:]
    session.add(BlockedIP(host_id=host.id, ip=ip, reason=reason[:500], blocked_at=now,
                          expires_at=now + timedelta(seconds=SECONDS[key]),
                          auto=bool(payload.get("auto")), decided_by=who))


async def expire_once(session: AsyncSession, now: datetime | None = None) -> int:
    """Desbloquea lo vencido. Devuelve cuantos desbloqueos mando."""
    now = now or datetime.now(timezone.utc)
    rows = (await session.execute(
        select(BlockedIP).where(BlockedIP.unblocked_at.is_(None))
    )).scalars().all()
    sent = 0
    for b in rows:
        if b.expires_at is None:
            # Anteriores a la duracion: fail2ban ya los solto.
            if b.blocked_at + timedelta(seconds=LEGACY_SECONDS) <= now:
                b.unblocked_at = b.blocked_at + timedelta(seconds=LEGACY_SECONDS)
            continue
        if b.expires_at <= now:
            session.add(Command(host_id=b.host_id, action="unblock_ip", payload={"ip": b.ip, "reason": "vencio"}))
            b.unblocked_at = now
            sent += 1
    await session.commit()
    return sent


# ----------------------------------------------------------- automatico

_exclude_cache: tuple[str, list] = ("", [])


def _excluded_networks() -> list:
    global _exclude_cache
    text = settings.auto_block_exclude or ""
    if _exclude_cache[0] != text:
        _exclude_cache = (text, netlists._networks(text, "AUTO_BLOCK_EXCLUDE"))
    return _exclude_cache[1]


def excluded(ip_text: str | None) -> str | None:
    """Por que esta IP no se bloquea sola (None: se puede)."""
    ip = netlists.parse_ip(ip_text)
    if ip is None:
        return "no es una IP"
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
        return "IP local"
    if netlists.is_proxy(ip_text):
        return "IP de un proxy o tunel"
    if any(ip.version == n.version and ip in n for n in _excluded_networks()):
        return "esta en las excepciones del bloqueo automatico"
    if not ip.is_global and not settings.auto_block_private:
        return "IP privada (red local)"
    return None


def _path(uri: str | None) -> str:
    return urlsplit(uri or "").path or (uri or "")


def auto_reason(event: SecurityEvent) -> str | None:
    """Por que el evento es claramente un ataque (None: lo decide el admin)."""
    d = event.detail or {}
    if event.suggested_action != "block_ip" or event.status != "open" or event.kind in NEVER_AUTO:
        return None
    if d.get("detras_de_proxy") or d.get("ip_de_proxy"):
        return None
    kind = event.kind
    if kind in ("ssh_brute_force", "pve_brute_force"):
        return f"fuerza bruta: {d.get('failures')} logins fallidos en {d.get('window_seconds')} s"
    if kind == "brute_force":
        return f"{d.get('requests_in_window')} peticiones en {d.get('window_seconds')} s"
    if kind == "protected_path":
        return f"pidio la ruta protegida {str(d.get('path') or '')[:80]}"
    if kind == "path_scan" and len(d.get("rutas_sospechosas") or []) >= SCAN_PATHS:
        return f"probo {len(d['rutas_sospechosas'])} rutas de escaner"
    if kind == "waf_attack" and event.severity == "critical" and int(d.get("hits") or 0) >= WAF_MIN_HITS:
        paths = {_path(s.get("uri")) for s in d.get("samples") or []}
        types = d.get("attack_types") or []
        if len(types) >= 2 or len(paths) >= 2:
            return f"ataque web ({', '.join(types[:4]) or 'reglas criticas'}) en {d.get('hits')} peticiones"
    if d.get("lista_de_amenazas"):
        return "la IP esta en una lista de redes maliciosas"
    return None


async def auto_block(session: AsyncSession, host: Host, event: SecurityEvent) -> str | None:
    """Bloquea sola la IP del evento si es claramente un ataque. Devuelve el
    texto del bloqueo (para el aviso) o None. El evento queda aprobado por
    "automatico": si la IP vuelve a atacar despues de vencer, es un evento
    nuevo y un bloqueo nuevo, un escalon mas arriba."""
    if not settings.auto_block_enabled:
        return None
    reason = auto_reason(event)
    if reason is None:
        return None
    ip = event.source_ip or ""
    if excluded(ip) is not None:
        return None
    if await active_block(session, host.id, ip) is not None or await pending_block(session, host.id, ip):
        return None
    now = datetime.now(timezone.utc)
    previous = await previous_blocks(session, ip, now)
    key = auto_step(previous)
    session.add(block_command(host.id, ip, key, event_id=event.id, auto=True, previous=previous))
    suggested = step(previous)
    text = f"{label(key)} ({ordinal(previous + 1)} bloqueo de esta IP en {HISTORY_DAYS} dias): {reason}"
    detail = dict(event.detail or {})
    detail["bloqueo_automatico"] = text
    if suggested != key:
        detail["bloqueo_sugerido"] = label(suggested)
    event.detail = detail
    event.status = "approved"
    event.decided_by, event.decided_at = "automatico", now
    await session.commit()
    logger.info("Bloqueo automatico de %s en %s por %s: %s", ip, host.name, label(key), reason)
    return text
