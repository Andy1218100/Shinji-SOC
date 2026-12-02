"""Disponibilidad: un host que deja de mandar metricas.

El agente manda metricas cada 15 s y cada envio actualiza hosts.last_seen
(api/metrics.py). Si pasan mas de HOST_OFFLINE_SECONDS sin reporte, el host
queda "sin reportar": se abre una caida (host_outages) y se avisa como
critico. Cuando vuelve a reportar, se cierra y se avisa que volvio.

No distingue la causa (apagado, sin red, agente detenido o el panel sin
llegar al host): solo que el panel dejo de recibir datos, y lo dice asi.
"""

import logging
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.core.config import settings
from app.models.host import Host, HostOutage
from app.services import notify

logger = logging.getLogger("availability")

# Tras reiniciar el panel, los agentes tardan unos segundos en volver a
# mandar: sin esta espera, todos los hosts saldrian "sin reportar".
_STARTED = time.monotonic()

CAUSES = "puede estar apagado, sin red o con el agente detenido"


def is_offline(last_seen: datetime | None, now: datetime, threshold: int) -> bool:
    """Un host que nunca reporto no esta caido: todavia no se instalo."""
    return last_seen is not None and (now - last_seen).total_seconds() > threshold


def duration_text(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} h {minutes} min" if minutes else f"{hours} h"
    days, hours = divmod(hours, 24)
    return f"{days} d {hours} h" if hours else f"{days} d"


def offline_notice(host, last_seen: datetime, now: datetime) -> tuple[str, str, str, str]:
    return (
        f"offline|{host.id}", "critical",
        f"Shinji SOC · CRITICAL · {host.name}: sin reportar",
        f"{host.name} no manda datos al panel hace {duration_text((now - last_seen).total_seconds())}: {CAUSES}.",
    )


def back_notice(host, started_at: datetime, now: datetime) -> tuple[str, str, str, str]:
    # Misma severidad que el aviso de caida: quien recibio uno recibe el otro.
    return (
        f"online|{host.id}", "critical",
        f"Shinji SOC · {host.name} volvio a reportar",
        f"{host.name} vuelve a mandar datos. Estuvo sin reportar {duration_text((now - started_at).total_seconds())}.",
    )


async def check_once(session, now: datetime | None = None, wait_after_start: bool = True) -> list[tuple]:
    """Abre y cierra caidas. Devuelve los avisos mandados (para los tests)."""
    threshold = settings.host_offline_seconds
    if wait_after_start and time.monotonic() - _STARTED < threshold:
        return []
    now = now or datetime.now(timezone.utc)
    hosts = (await session.execute(select(Host))).scalars().all()
    open_by_host = {
        o.host_id: o
        for o in (await session.execute(select(HostOutage).where(HostOutage.ended_at.is_(None)))).scalars().all()
    }
    notices = []
    for host in hosts:
        outage = open_by_host.get(host.id)
        offline = is_offline(host.last_seen, now, threshold)
        if offline and outage is None:
            session.add(HostOutage(host_id=host.id, started_at=host.last_seen, detected_at=now))
            notices.append(offline_notice(host, host.last_seen, now))
        elif outage is not None and not offline:
            # Fin de la caida: el reporte con que volvio (a lo sumo un ciclo
            # despues del primero). Con `now`, una caida nueva que empieza en
            # ese mismo reporte se solaparia con esta.
            outage.ended_at = max(host.last_seen, outage.started_at)
            notices.append(back_notice(host, outage.started_at, now))
    if notices:
        await session.commit()
        for notice in notices:
            logger.info("%s", notice[2])
            notify.notify_later(*notice)
    return notices


def downtime_seconds(outages, since: datetime, until: datetime) -> float:
    """Segundos sin reportar dentro de [since, until]. Una caida abierta
    cuenta hasta `until`; los tramos que se solapan se cuentan una vez."""
    spans = sorted((max(o.started_at, since), min(o.ended_at or until, until)) for o in outages)
    total, cursor = 0.0, since
    for start, end in spans:
        start = max(start, cursor)
        if end > start:
            total += (end - start).total_seconds()
            cursor = end
    return total


async def uptime(session, host, since: datetime, until: datetime) -> dict:
    """Disponibilidad de un host en el periodo: porcentaje del tiempo que
    reporto. El periodo empieza cuando el host se creo si es posterior."""
    start = max(since, host.created_at) if host.created_at else since
    span = (until - start).total_seconds()
    outages = (
        await session.execute(
            select(HostOutage).where(
                HostOutage.host_id == host.id,
                HostOutage.started_at < until,
                (HostOutage.ended_at.is_(None)) | (HostOutage.ended_at > start),
            ).order_by(HostOutage.started_at)
        )
    ).scalars().all()
    down = downtime_seconds(outages, start, until)
    return {
        "percent": None if span <= 0 else round(min(100.0, max(0.0, 100 * (span - down) / span)), 2),
        "downtime_seconds": int(down),
        "outages": len(outages),
    }


def last_days(days: int, now: datetime | None = None) -> tuple[datetime, datetime]:
    now = now or datetime.now(timezone.utc)
    return now - timedelta(days=days), now
