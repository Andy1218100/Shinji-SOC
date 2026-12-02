"""Lista blanca de IPs: nunca se bloquean solas, y bloquearlas a mano exige
quitarlas antes de la lista (para no bloquearte a ti mismo).

Ademas de las que agrega un admin, el panel mantiene en la lista su propia
IP publica (ALLOWLIST_PUBLIC_IP): la consulta cada PUBLIC_IP_REFRESH_HOURS
horas a un servicio externo, porque detras de NAT el panel no la conoce. Si
cambia, la anterior sale de la lista. Si todos los servicios fallan, se
queda la ultima conocida y se reintenta en 10 minutos.
"""

import asyncio
import ipaddress
import logging
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.db import SessionLocal
from app.models.security import AllowedIP, BlockedIP, Command
from app.services import netlists

logger = logging.getLogger("allowlist")

PUBLIC_SOURCE = "panel_publico"
# Responden solo la IP, en texto plano.
PUBLIC_IP_SERVICES = ("https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip")
RETRY_SECONDS = 600
TICK_SECONDS = 60
# Mas amplio que esto apagaria el bloqueo para medio internet.
MIN_PREFIX = {4: 8, 6: 32}

state = {"checked_at": None, "ip": None, "error": None, "service": None}


def normalize(text: str) -> str:
    """IP o rango valido, en su forma canonica. ValueError con el motivo."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("Escribe una IP o un rango")
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        raise ValueError(f"'{raw[:60]}' no es una IP ni un rango (ej. 203.0.113.10 o 198.51.100.0/24)") from None
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise ValueError(f"Rango demasiado amplio: como maximo /{MIN_PREFIX[net.version]} en IPv{net.version}")
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def parse_networks(rows) -> list:
    nets = []
    for value in rows:
        try:
            nets.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return nets


async def networks(session: AsyncSession) -> list:
    return parse_networks((await session.execute(select(AllowedIP.network))).scalars().all())


def contains(nets, ip_text: str | None) -> bool:
    ip = netlists.parse_ip(ip_text)
    return ip is not None and any(ip.version == n.version and ip in n for n in nets)


async def unblock_matching(session: AsyncSession, network: str, now: datetime | None = None) -> int:
    """Desbloquea en todos los hosts lo que cae en la entrada nueva (por si
    te bloqueaste a ti mismo)."""
    now = now or datetime.now(timezone.utc)
    nets = parse_networks([network])
    count = 0
    for b in (await session.execute(select(BlockedIP).where(BlockedIP.unblocked_at.is_(None)))).scalars().all():
        if contains(nets, b.ip):
            session.add(Command(host_id=b.host_id, action="unblock_ip", payload={"ip": b.ip, "reason": "lista blanca"}))
            b.unblocked_at = now
            count += 1
    return count


async def fetch_public_ip(client: httpx.AsyncClient) -> tuple[str, str]:
    """(ip, servicio). ValueError si ningun servicio dio una IP publica."""
    errors = []
    for url in PUBLIC_IP_SERVICES:
        try:
            resp = await client.get(url, timeout=10)
            resp.raise_for_status()
            text = resp.text.strip()
            ip = ipaddress.ip_address(text)
            if not ip.is_global:
                raise ValueError(f"no es publica: {text[:40]}")
            return str(ip), url.split("/")[2]
        except Exception as exc:
            errors.append(f"{url.split('/')[2]}: {str(exc)[:80] or type(exc).__name__}")
    raise ValueError("; ".join(errors))


async def refresh_public_ip(session: AsyncSession, client: httpx.AsyncClient | None = None,
                            now: datetime | None = None) -> str | None:
    """Pone al dia la entrada de la IP publica del panel. Devuelve la IP o
    None (apagado o sin respuesta)."""
    now = now or datetime.now(timezone.utc)
    current = (await session.execute(select(AllowedIP).where(AllowedIP.source == PUBLIC_SOURCE))).scalars().all()
    if not settings.allowlist_public_ip:
        for row in current:
            await session.delete(row)
        await session.commit()
        state.update(checked_at=now, ip=None, error=None, service=None)
        return None
    own = client is None
    client = client or httpx.AsyncClient(headers={"User-Agent": "shinji-soc"})
    try:
        ip, service = await fetch_public_ip(client)
    except ValueError as exc:
        state.update(checked_at=now, error=str(exc)[:300])
        logger.warning("No se pudo saber la IP publica del panel: %s", exc)
        return None
    finally:
        if own:
            await client.aclose()
    keep = None
    for row in current:
        if row.network == ip and keep is None:
            keep = row
        else:
            await session.delete(row)
    existing_manual = (await session.execute(select(AllowedIP).where(AllowedIP.network == ip))).scalars().first()
    if keep is None and existing_manual is None:
        keep = AllowedIP(network=ip, source=PUBLIC_SOURCE, created_by="panel")
        session.add(keep)
    if keep is not None:
        keep.note = f"IP publica de este panel (segun {service})"
        keep.updated_at = now
    await session.commit()
    if keep is not None and keep.network == ip:
        await unblock_matching(session, ip, now)
        await session.commit()
    state.update(checked_at=now, ip=ip, error=None, service=service)
    return ip


def public_state() -> dict:
    hours = settings.public_ip_refresh_hours
    checked = state["checked_at"]
    return {
        "enabled": settings.allowlist_public_ip,
        "refresh_hours": hours,
        "checked_at": checked.isoformat() if checked else None,
        "ip": state["ip"],
        "error": state["error"],
    }


async def run_forever() -> None:
    last: datetime | None = None
    last_enabled = None
    wait = 0
    while True:
        now = datetime.now(timezone.utc)
        due = (last is None or now - last >= timedelta(seconds=wait)
               or settings.allowlist_public_ip != last_enabled)
        if due:
            try:
                async with SessionLocal() as session:
                    ip = await refresh_public_ip(session, now=now)
                ok = ip is not None or not settings.allowlist_public_ip
                wait = settings.public_ip_refresh_hours * 3600 if ok else RETRY_SECONDS
            except Exception:
                logger.exception("Fallo la revision de la IP publica del panel")
                wait = RETRY_SECONDS
            last, last_enabled = now, settings.allowlist_public_ip
        await asyncio.sleep(TICK_SECONDS)
