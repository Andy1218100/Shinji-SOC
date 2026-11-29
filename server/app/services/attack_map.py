"""Mapa de ataques en vivo: cada intento hostil, con su origen.

La idea es la del Attack Map de T-Pot (contadores de 1 minuto, 1 hora y 24
horas; color por servicio; ranking de IPs y paises; lista en vivo), con
codigo propio y sobre lo que ve Shinji SOC, que no es un honeypot sino los
servidores reales:

- SSH y PROXMOX: cada login fallido (agent/auth_watch.py);
- WAF: cada peticion que supero el umbral de OWASP CRS (bloqueada o no);
- WEB: cada peticion a una ruta de escaner en los logs de acceso.

Un evento de seguridad agrupa muchos intentos de una IP; aca se guarda cada
uno (tabla attack_hits, purgada segun RETENTION_REQUESTS_DAYS). Las IPs de
Cloudflare o de un tunel no se guardan: su ubicacion no es la del atacante.
"""

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import distinct, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.host import Host
from app.models.security import AttackHit
from app.services import geoip, netlists
from app.services.event_bus import EventBus

logger = logging.getLogger("attack_map")

attack_hits_bus = EventBus()

SERVICES = ("SSH", "PROXMOX", "WAF", "WEB")
SERVICE_PORTS = {"SSH": 22, "PROXMOX": 8006}
# Un lote grande (un escaneo) no debe llenar el navegador: el mapa dibuja a
# lo sumo esto por lote; los contadores y tablas salen de la base.
STREAM_MAX_PER_BATCH = 200


def hit(service: str, ip: str, outcome: str, info: str | None, ts: datetime | None = None) -> dict:
    return {"service": service, "ip": ip, "outcome": outcome, "info": (info or "")[:200] or None, "ts": ts}


async def record(session: AsyncSession, host: Host, hits: list[dict]) -> None:
    """Guarda los intentos y los manda al mapa en vivo. Hace commit."""
    now = datetime.now(timezone.utc)
    rows = []
    for h in hits:
        ip = netlists.parse_ip(h["ip"])
        if ip is None or netlists.is_proxy(ip):
            continue
        geo = geoip.lookup(str(ip))
        ts = h.get("ts") if h.get("ts") is not None and h["ts"].tzinfo is not None else now
        rows.append(AttackHit(host_id=host.id, ts=ts, ip=str(ip), service=h["service"], outcome=h["outcome"],
                              info=h.get("info"), country=geo.country, iso=geo.iso, lat=geo.lat, lon=geo.lon))
    if not rows:
        return
    session.add_all(rows)
    await session.commit()
    attack_hits_bus.publish({"hits": [serialize(r, host.name) for r in rows[-STREAM_MAX_PER_BATCH:]]})


def serialize(row: AttackHit, host_name: str | None) -> dict:
    return {"ts": row.ts.isoformat() if row.ts else None, "ip": row.ip, "service": row.service,
            "port": SERVICE_PORTS.get(row.service), "outcome": row.outcome, "info": row.info,
            "country": row.country, "iso": row.iso, "lat": row.lat, "lon": row.lon,
            "host_id": str(row.host_id), "host": host_name}


def parse_home(value: str | None) -> tuple[float, float] | None:
    """ATTACK_MAP_HOME = "lat,lon" -> (lat, lon), o None si no es valido."""
    try:
        lat, lon = (float(x) for x in str(value or "").split(","))
    except ValueError:
        return None
    return (lat, lon) if -90 <= lat <= 90 and -180 <= lon <= 180 else None


async def summary(session: AsyncSession, recent: int = 50) -> dict:
    now = datetime.now(timezone.utc)
    day = now - timedelta(hours=24)
    hour = now - timedelta(hours=1)

    stats = (await session.execute(select(
        func.count().filter(AttackHit.ts >= now - timedelta(minutes=1)),
        func.count().filter(AttackHit.ts >= hour),
        func.count(),
        func.count().filter(AttackHit.outcome == "bloqueado"),
        func.count(distinct(AttackHit.ip)),
    ).where(AttackHit.ts >= day))).one()

    services = (await session.execute(
        select(AttackHit.service, func.count()).where(AttackHit.ts >= day).group_by(AttackHit.service)
    )).all()

    top_ips = (await session.execute(
        select(AttackHit.ip, func.count().label("n"), func.max(AttackHit.country), func.max(AttackHit.iso),
               func.max(AttackHit.ts), func.array_agg(distinct(AttackHit.service)))
        .where(AttackHit.ts >= day).group_by(AttackHit.ip).order_by(func.count().desc()).limit(10)
    )).all()

    top_countries = (await session.execute(
        select(AttackHit.country, func.max(AttackHit.iso), func.count(), func.count(distinct(AttackHit.ip)))
        .where(AttackHit.ts >= day, AttackHit.country.is_not(None))
        .group_by(AttackHit.country).order_by(func.count().desc()).limit(10)
    )).all()

    origins = (await session.execute(
        select(AttackHit.lat, AttackHit.lon, AttackHit.service, func.count(), func.max(AttackHit.ts),
               func.max(AttackHit.country), func.max(AttackHit.iso))
        .where(AttackHit.ts >= hour, AttackHit.lat.is_not(None))
        .group_by(AttackHit.lat, AttackHit.lon, AttackHit.service)
        .order_by(func.max(AttackHit.ts).desc()).limit(300)
    )).all()

    hosts = (await session.execute(select(Host))).scalars().all()
    names = {h.id: h.name for h in hosts}
    latest = (await session.execute(
        select(AttackHit).order_by(AttackHit.ts.desc()).limit(recent)
    )).scalars().all()

    home = parse_home(settings.attack_map_home)
    host_points = []
    for h in hosts:
        geo = geoip.lookup(h.ip_address) if h.ip_address else None
        point = (geo.lat, geo.lon) if geo and geo.lat is not None else home
        if point:
            host_points.append({"id": str(h.id), "name": h.name, "lat": point[0], "lon": point[1]})

    return {
        "stats": {"last_1m": stats[0], "last_1h": stats[1], "last_24h": stats[2], "blocked_24h": stats[3],
                  "ips_24h": stats[4]},
        "services": {s: n for s, n in services},
        "top_ips": [{"ip": r[0], "hits": r[1], "country": r[2], "iso": r[3], "last": r[4].isoformat() if r[4] else None,
                     "services": sorted(x for x in (r[5] or []) if x)} for r in top_ips],
        "top_countries": [{"country": r[0], "iso": r[1], "hits": r[2], "ips": r[3]} for r in top_countries],
        "origins": [{"lat": r[0], "lon": r[1], "service": r[2], "hits": r[3],
                     "last": r[4].isoformat() if r[4] else None, "country": r[5], "iso": r[6]} for r in origins],
        "recent": [serialize(r, names.get(r.host_id)) for r in latest],
        "hosts": host_points,
        "geoip": geoip.is_configured(),
    }
