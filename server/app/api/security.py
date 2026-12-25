import asyncio
import json
import uuid
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_admin
from app.core.db import get_db
from app.models.host import Host
from app.models.security import AllowedIP, AttackHit, BlockedIP, Command, KnownProcess, SecurityEvent
from app.models.user import User
from app.schemas.security import (AllowedIPCreate, AllowedIPOut, AllowProcessRequest, BlockedIPOut, KnownProcessOut,
                                  SecurityEventOut)
from app.services import allowlist, attack_map, auth, availability, blocking, geoip, known_processes, reports
from app.services.attack_map import attack_hits_bus
from app.services.event_bus import security_events_bus

router = APIRouter(prefix="/api/v1", tags=["security"])

SSE_KEEPALIVE_SECONDS = 15
# Un stream SSE abierto para siempre bloquea el reinicio/shutdown del
# proceso (uvicorn espera a que las conexiones abiertas terminen solas).
# Lo cerramos cada tanto y dejamos que EventSource reconecte solo.
SSE_MAX_CONNECTION_SECONDS = 300


def _sse(request: Request, bus) -> StreamingResponse:
    queue = bus.subscribe()

    async def event_generator():
        started = asyncio.get_event_loop().time()
        try:
            while asyncio.get_event_loop().time() - started < SSE_MAX_CONNECTION_SECONDS:
                if await request.is_disconnected():
                    break
                try:
                    message = await asyncio.wait_for(queue.get(), timeout=SSE_KEEPALIVE_SECONDS)
                    yield f"data: {json.dumps(message)}\n\n"
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        finally:
            bus.unsubscribe(queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@router.get("/security-events/stream", dependencies=[Depends(get_current_user)])
async def stream_security_events(request: Request):
    return _sse(request, security_events_bus)


@router.get("/attack-map/summary", dependencies=[Depends(get_current_user)])
async def attack_map_summary(db: AsyncSession = Depends(get_db)):
    """Contadores, rankings y ultimos intentos para el mapa en vivo."""
    return await attack_map.summary(db)


@router.get("/attack-map/stream", dependencies=[Depends(get_current_user)])
async def attack_map_stream(request: Request):
    """Cada lote de intentos nuevos, para dibujar los arcos en vivo."""
    return _sse(request, attack_hits_bus)


async def _host_names(db: AsyncSession) -> dict:
    return {h.id: h.name for h in (await db.execute(select(Host))).scalars().all()}


LIST_LIMIT = 500


@router.get("/security-events", response_model=list[SecurityEventOut], dependencies=[Depends(get_current_user)])
async def list_security_events(
    status: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    newest = select(SecurityEvent).order_by(SecurityEvent.created_at.desc())
    if status:
        events = (await db.execute(newest.where(SecurityEvent.status == status).limit(LIST_LIMIT))).scalars().all()
    else:
        # Las abiertas van siempre, aunque sean viejas: con solo los ultimos
        # 500, el historial de un proceso conocido las dejaba afuera y el
        # contador del menu (que pide status=open) no coincidia con la pagina.
        opened = (await db.execute(newest.where(SecurityEvent.status == "open").limit(LIST_LIMIT))).scalars().all()
        rest = (await db.execute(newest.where(SecurityEvent.status != "open").limit(LIST_LIMIT))).scalars().all()
        events = sorted([*opened, *rest], key=lambda e: e.created_at, reverse=True)
    names = await _host_names(db)
    commands: dict = {}
    ids = [e.id for e in events if e.status == "approved"]
    if ids:
        rows = (await db.execute(select(Command).where(Command.security_event_id.in_(ids))
                                 .order_by(Command.created_at))).scalars().all()
        commands = {c.security_event_id: c for c in rows}  # el ultimo gana
    previous = await blocking.previous_by_ip(
        db, {e.source_ip for e in events if e.suggested_action == "block_ip" and e.source_ip})
    allowed = await allowlist.networks(db)
    out = []
    for e in events:
        item = SecurityEventOut.model_validate(e)
        item.host_name = names.get(e.host_id)
        cmd = commands.get(e.id)
        if cmd is not None:
            item.command_status, item.command_result = cmd.status, (cmd.result or "")[:300] or None
            if cmd.action == "block_ip" and (cmd.payload or {}).get("duration"):
                item.command_duration = blocking.label(cmd.payload["duration"])
        if e.suggested_action == "block_ip" and e.source_ip:
            item.block_previous = previous.get(e.source_ip, 0)
            item.block_suggested = blocking.step(item.block_previous)
            item.allowlisted = allowlist.contains(allowed, e.source_ip)
        out.append(item)
    return out


@router.post("/security-events/{event_id}/allow")
async def allow_security_event(event_id: str, payload: AllowProcessRequest, db: AsyncSession = Depends(get_db),
                               admin: User = Depends(require_admin)):
    """Marca el programa del evento como conocido: este evento y los
    proximos iguales quedan como "info" en el historial, sin notificacion.
    Pide MFA porque silencia alertas."""
    event = (await db.execute(select(SecurityEvent).where(SecurityEvent.id == event_id))).scalar_one_or_none()
    if event is None:
        raise HTTPException(status_code=404, detail="Evento no encontrado")
    if event.kind not in known_processes.RULE_KINDS:
        raise HTTPException(status_code=400, detail="Solo los puertos nuevos y las salidas de cuentas de servicio "
                                                    "se pueden marcar como proceso conocido")
    if not await auth.check_totp(db, admin, payload.mfa_code):
        raise HTTPException(status_code=401, detail="Codigo MFA invalido")
    detail = event.detail or {}
    process = known_processes.process_name(detail)
    try:
        known_processes.check_rule(process, payload.match_user and bool(detail.get("user")))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    bad, _ = known_processes.signals(event.kind, detail)
    if bad:
        raise HTTPException(status_code=400, detail="El evento tiene senales de intrusion ("
                                                    + "; ".join(bad) + "): no se marca como conocido")
    unit = (detail.get("context") or {}).get("unit") if payload.match_unit else None
    rule = KnownProcess(host_id=event.host_id if payload.scope == "host" else None, kind=event.kind,
                        process=process, user=detail.get("user") if payload.match_user else None,
                        unit=unit or None, created_by=admin.username)
    db.add(rule)
    await db.flush()

    # Este evento y los abiertos iguales (p. ej. varios puertos del mismo
    # programa a la vez) pasan a info.
    opened = (await db.execute(select(SecurityEvent).where(
        SecurityEvent.kind == event.kind, SecurityEvent.status == "open"))).scalars().all()
    changed = 0
    for e in {event, *opened}:
        if e is event or (known_processes.rule_matches(rule, e.host_id, e.kind, e.detail or {})
                          and not known_processes.signals(e.kind, e.detail or {})[0]):
            e.severity, e.status, e.suggested_action = "info", "allowed", None
            e.decided_by, e.decided_at = admin.username, datetime.now(timezone.utc)
            e.detail = {**(e.detail or {}), "proceso_conocido": known_processes.rule_text(rule)}
            changed += 1
    await db.commit()
    security_events_bus.publish({"event_id": str(event.id)})
    return {"status": "ok", "rule_id": str(rule.id), "events": changed}


@router.get("/known-processes", response_model=list[KnownProcessOut], dependencies=[Depends(get_current_user)])
async def list_known_processes(db: AsyncSession = Depends(get_db)):
    names = await _host_names(db)
    rows = (await db.execute(select(KnownProcess).order_by(KnownProcess.created_at.desc()))).scalars().all()
    out = []
    for r in rows:
        item = KnownProcessOut.model_validate(r)
        item.host_name = names.get(r.host_id) if r.host_id else None
        out.append(item)
    return out


@router.delete("/known-processes/{rule_id}", dependencies=[Depends(require_admin)])
async def delete_known_process(rule_id: str, db: AsyncSession = Depends(get_db)):
    """Quitar una regla vuelve a alertar ese programa (los eventos ya
    guardados quedan como estaban)."""
    rule = (await db.execute(select(KnownProcess).where(KnownProcess.id == rule_id))).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail="Regla no encontrada")
    await db.delete(rule)
    await db.commit()
    return {"status": "ok"}


@router.post("/security-events/{event_id}/approve")
async def approve_security_event(event_id: str, duration: str | None = Query(default=None),
                                 db: AsyncSession = Depends(get_db), admin: User = Depends(require_admin)):
    """duration (solo bloqueos): 5m, 30m, 1h, 6h, 24h, 3d o 7d. Sin ella, la
    que propone la escalera segun los bloqueos anteriores de la IP."""
    event = (
        await db.execute(select(SecurityEvent).where(SecurityEvent.id == event_id))
    ).scalar_one_or_none()
    if event is None:
        raise HTTPException(status_code=404, detail="Evento no encontrado")
    if not event.suggested_action:
        raise HTTPException(status_code=400, detail="Este evento no tiene una accion sugerida")
    now = datetime.now(timezone.utc)

    if event.suggested_action == "block_ip":
        if duration is not None and duration not in blocking.SECONDS:
            raise HTTPException(status_code=400, detail="Duracion invalida (5m, 30m, 1h, 6h, 24h, 3d o 7d)")
        if allowlist.contains(await allowlist.networks(db), event.source_ip):
            raise HTTPException(status_code=409, detail="Esa IP esta en la lista blanca: quitala de la lista para "
                                                        "poder bloquearla")
        previous = await blocking.previous_blocks(db, event.source_ip, now)
        key = duration or blocking.step(previous)
        active = await blocking.active_block(db, event.host_id, event.source_ip)
        if active is not None:
            # Ya esta bloqueada en ese host: solo se alarga el plazo.
            until = blocking.extend(active, key, now)
            event.status = "approved"
            event.decided_by, event.decided_at = admin.username, now
            event.detail = {**(event.detail or {}),
                            "bloqueo_extendido": f"{blocking.label(key)} (ya estaba bloqueada)"}
            await db.commit()
            return {"status": "ok", "extended_until": until.isoformat()}
        command = blocking.block_command(event.host_id, event.source_ip, key, event_id=event.id,
                                         by=admin.username, previous=previous)
    elif event.suggested_action == "kill_process":
        command = Command(host_id=event.host_id, security_event_id=event.id, action="kill_process",
                          payload={"pid": event.detail.get("pid"), "cmdline": event.detail.get("cmdline")})
    else:
        raise HTTPException(status_code=400, detail="Accion sugerida desconocida")

    db.add(command)
    event.status = "approved"
    event.decided_by, event.decided_at = admin.username, now
    await db.commit()
    return {"status": "ok", "command_id": str(command.id)}


@router.post("/security-events/{event_id}/dismiss")
async def dismiss_security_event(event_id: str, db: AsyncSession = Depends(get_db),
                                 admin: User = Depends(require_admin)):
    event = (
        await db.execute(select(SecurityEvent).where(SecurityEvent.id == event_id))
    ).scalar_one_or_none()
    if event is None:
        raise HTTPException(status_code=404, detail="Evento no encontrado")
    event.status = "dismissed"
    event.decided_by, event.decided_at = admin.username, datetime.now(timezone.utc)
    await db.commit()
    return {"status": "ok"}


@router.get("/blocked-ips", response_model=list[BlockedIPOut], dependencies=[Depends(get_current_user)])
async def list_blocked_ips(db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(BlockedIP).where(BlockedIP.unblocked_at.is_(None)).order_by(BlockedIP.blocked_at.desc())
    )
    names = await _host_names(db)
    rows = result.scalars().all()
    previous = await blocking.previous_by_ip(db, {b.ip for b in rows})
    out = []
    for b in rows:
        item = BlockedIPOut.model_validate(b)
        geo = geoip.lookup(b.ip)
        item.host_name, item.country, item.iso = names.get(b.host_id), geo.country, geo.iso
        item.previous = previous.get(b.ip, 1)
        item.suggested = blocking.step(item.previous)
        out.append(item)
    return out


@router.post("/blocked-ips/{blocked_id}/extend")
async def extend_block(blocked_id: str, duration: str = Query(...), db: AsyncSession = Depends(get_db),
                       admin: User = Depends(require_admin)):
    """Bloquear mas tiempo: el plazo nuevo corre desde ahora, con tope de 1
    semana desde que empezo el bloqueo (lo que fail2ban lo mantiene)."""
    if duration not in blocking.SECONDS:
        raise HTTPException(status_code=400, detail="Duracion invalida (5m, 30m, 1h, 6h, 24h, 3d o 7d)")
    blocked = (await db.execute(select(BlockedIP).where(BlockedIP.id == blocked_id))).scalar_one_or_none()
    if blocked is None or blocked.unblocked_at is not None:
        raise HTTPException(status_code=404, detail="Ese bloqueo ya no esta activo")
    if blocked.expires_at is None:
        raise HTTPException(status_code=400, detail="Bloqueo anterior a la duracion: fail2ban lo suelta a la hora")
    until = blocking.extend(blocked, duration)
    blocked.decided_by = admin.username
    await db.commit()
    return {"status": "ok", "expires_at": until.isoformat()}


@router.post("/blocked-ips/{blocked_id}/unblock", dependencies=[Depends(require_admin)])
async def unblock_ip(blocked_id: str, db: AsyncSession = Depends(get_db)):
    blocked = (await db.execute(select(BlockedIP).where(BlockedIP.id == blocked_id))).scalar_one_or_none()
    if blocked is None:
        raise HTTPException(status_code=404, detail="No encontrado")

    command = Command(host_id=blocked.host_id, action="unblock_ip", payload={"ip": blocked.ip})
    db.add(command)
    blocked.unblocked_at = datetime.now(timezone.utc)
    await db.commit()
    return {"status": "ok", "command_id": str(command.id)}


# --------------------------------------------------------------- lista blanca

@router.get("/allowlist", dependencies=[Depends(get_current_user)])
async def list_allowlist(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(AllowedIP).order_by(AllowedIP.source.desc(), AllowedIP.created_at))).scalars().all()
    return {"entries": [AllowedIPOut.model_validate(r) for r in rows], "public_ip": allowlist.public_state()}


@router.post("/allowlist")
async def add_allowlist(payload: AllowedIPCreate, db: AsyncSession = Depends(get_db),
                        admin: User = Depends(require_admin)):
    """Pide MFA: una IP en la lista blanca no se bloquea nunca sola. Si ya
    estaba bloqueada (te bloqueaste a ti mismo), se desbloquea."""
    if not await auth.check_totp(db, admin, payload.mfa_code):
        raise HTTPException(status_code=401, detail="Codigo MFA invalido")
    try:
        network = allowlist.normalize(payload.network)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if (await db.execute(select(AllowedIP).where(AllowedIP.network == network))).scalars().first():
        raise HTTPException(status_code=409, detail=f"{network} ya esta en la lista blanca")
    entry = AllowedIP(network=network, note=(payload.note or "").strip()[:200] or None, source="manual",
                      created_by=admin.username)
    db.add(entry)
    unblocked = await allowlist.unblock_matching(db, network)
    await db.commit()
    await db.refresh(entry)
    return {"status": "ok", "entry": AllowedIPOut.model_validate(entry), "unblocked": unblocked}


@router.delete("/allowlist/{entry_id}", dependencies=[Depends(require_admin)])
async def delete_allowlist(entry_id: str, db: AsyncSession = Depends(get_db)):
    entry = (await db.execute(select(AllowedIP).where(AllowedIP.id == _uuid_or_none(entry_id, "entrada")))
             ).scalar_one_or_none()
    if entry is None:
        raise HTTPException(status_code=404, detail="No encontrada")
    if entry.source == allowlist.PUBLIC_SOURCE:
        raise HTTPException(status_code=400, detail="La IP publica del panel se maneja en Configuracion > Bloqueo "
                                                    "de IPs (Agregar sola la IP publica de este panel)")
    await db.delete(entry)
    await db.commit()
    return {"status": "ok"}


@router.post("/allowlist/refresh-public", dependencies=[Depends(require_admin)])
async def refresh_public_ip(db: AsyncSession = Depends(get_db)):
    """Revisar ahora la IP publica del panel (ademas de cada N horas)."""
    ip = await allowlist.refresh_public_ip(db)
    return {"ip": ip, "public_ip": allowlist.public_state()}


# ------------------------------------------------------------------ reportes

def _uuid_or_none(value: str | None, what: str) -> uuid.UUID | None:
    if not value:
        return None
    try:
        return uuid.UUID(value)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"{what} invalido")


async def _latest_commands(db: AsyncSession, event_ids) -> dict:
    if not event_ids:
        return {}
    rows = (await db.execute(select(Command).where(Command.security_event_id.in_(event_ids))
                             .order_by(Command.created_at))).scalars().all()
    return {c.security_event_id: c for c in rows}  # el ultimo gana


async def _export(db, since, until, min_severity, host_id, status, tz_name):
    tz = reports.zone(tz_name)
    start, end = reports.period(since, until, tz)
    if start >= end:
        raise HTTPException(status_code=400, detail="La fecha de inicio es posterior a la de fin")
    host_uuid = _uuid_or_none(host_id, "Host")
    stmt = select(SecurityEvent).where(SecurityEvent.created_at >= start, SecurityEvent.created_at < end)
    if host_uuid:
        stmt = stmt.where(SecurityEvent.host_id == host_uuid)
    if status:
        stmt = stmt.where(SecurityEvent.status == status)
    if min_severity:
        stmt = stmt.where(SecurityEvent.severity.in_(
            [s for s, n in reports.SEVERITY_ORDER.items() if n >= reports.SEVERITY_ORDER[min_severity]]))
    events = (await db.execute(stmt.order_by(SecurityEvent.created_at.desc())
                               .limit(reports.CSV_MAX_ROWS))).scalars().all()
    names = await _host_names(db)
    commands = await _latest_commands(db, [e.id for e in events if e.status == "approved"])
    return tz, start, end, host_uuid, events, names, commands


def _attachment(content: bytes | str, media_type: str, filename: str) -> Response:
    return Response(content=content, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"',
                             "Cache-Control": "no-store"})


def _file_stamp(start: datetime, end: datetime, tz) -> str:
    return f"{start.astimezone(tz):%Y%m%d}-{(end - timedelta(seconds=1)).astimezone(tz):%Y%m%d}"


SEVERITY_PATTERN = "^(info|warning|critical)$"
STATUS_PATTERN = "^(open|approved|dismissed|allowed)$"


@router.get("/security-events/export.csv", dependencies=[Depends(get_current_user)])
async def export_security_events_csv(
    since: date | None = None, until: date | None = None,
    min_severity: str | None = Query(default=None, pattern=SEVERITY_PATTERN),
    host_id: str | None = None, status: str | None = Query(default=None, pattern=STATUS_PATTERN),
    tz: str | None = None, db: AsyncSession = Depends(get_db),
):
    tz, start, end, _, events, names, commands = await _export(db, since, until, min_severity, host_id, status, tz)
    return _attachment(reports.events_csv(events, names, commands, tz), "text/csv; charset=utf-8",
                       f"eventos-{_file_stamp(start, end, tz)}.csv")


@router.get("/security-events/export.pdf")
async def export_security_events_pdf(
    since: date | None = None, until: date | None = None,
    min_severity: str | None = Query(default=None, pattern=SEVERITY_PATTERN),
    host_id: str | None = None, status: str | None = Query(default=None, pattern=STATUS_PATTERN),
    tz: str | None = None, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user),
):
    tz, start, end, host_uuid, events, names, commands = await _export(
        db, since, until, min_severity, host_id, status, tz)
    hosts = (await db.execute(select(Host).order_by(Host.name))).scalars().all()
    uptime = []
    for h in hosts:
        if host_uuid and h.id != host_uuid:
            continue
        u = await availability.uptime(db, h, start, end)
        uptime.append({"host": h.name, "percent": u["percent"], "outages": u["outages"],
                       "downtime": availability.duration_text(u["downtime_seconds"])})
    filters = reports.filters_text(start, end, tz, min_severity, names.get(host_uuid) if host_uuid else None, status)
    pdf = await asyncio.to_thread(reports.events_pdf, events, names, commands, uptime, tz=tz, start=start, end=end,
                                  filters=filters, generated_by=user.username)
    return _attachment(pdf, "application/pdf", f"eventos-{_file_stamp(start, end, tz)}.pdf")


@router.get("/security-events/{event_id}/report.pdf")
async def security_event_report(event_id: str, tz: str | None = None, db: AsyncSession = Depends(get_db),
                                user: User = Depends(get_current_user)):
    try:
        event_uuid = uuid.UUID(event_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Evento no encontrado")
    event = (await db.execute(select(SecurityEvent).where(SecurityEvent.id == event_uuid))).scalar_one_or_none()
    if event is None:
        raise HTTPException(status_code=404, detail="Evento no encontrado")
    names = await _host_names(db)
    commands = (await db.execute(select(Command).where(Command.security_event_id == event.id)
                                 .order_by(Command.created_at))).scalars().all()
    related, hits = [], []
    ip = event.source_ip or ""
    if ip and not ip.startswith("local:"):
        others = (await db.execute(
            select(SecurityEvent).where(SecurityEvent.source_ip == ip, SecurityEvent.id != event.id)
            .order_by(SecurityEvent.created_at.desc()).limit(20))).scalars().all()
        related = [(r, names.get(r.host_id, "")) for r in others]
        hits = [(reports.HIT_LABELS.get(s, s), n) for s, n in (await db.execute(
                    select(AttackHit.service, func.count()).where(
                        AttackHit.host_id == event.host_id, AttackHit.ip == ip,
                        AttackHit.ts >= event.created_at - timedelta(hours=1))
                    .group_by(AttackHit.service).order_by(func.count().desc()))).all()]
    zone = reports.zone(tz)
    pdf = await asyncio.to_thread(reports.incident_pdf, event, host_name=names.get(event.host_id, ""),
                                  commands=list(commands), related=related, hits=hits, tz=zone,
                                  generated_by=user.username)
    return _attachment(pdf, "application/pdf", f"incidente-{str(event.id)[:8]}.pdf")
