import asyncio
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_admin
from app.core.db import get_db
from app.models.host import Host
from app.models.security import BlockedIP, Command, KnownProcess, SecurityEvent
from app.models.user import User
from app.schemas.security import AllowProcessRequest, BlockedIPOut, KnownProcessOut, SecurityEventOut
from app.services import attack_map, auth, geoip, known_processes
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


@router.get("/security-events", response_model=list[SecurityEventOut], dependencies=[Depends(get_current_user)])
async def list_security_events(
    status: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(SecurityEvent).order_by(SecurityEvent.created_at.desc()).limit(500)
    if status:
        stmt = stmt.where(SecurityEvent.status == status)
    events = (await db.execute(stmt)).scalars().all()
    names = await _host_names(db)
    commands: dict = {}
    ids = [e.id for e in events if e.status == "approved"]
    if ids:
        rows = (await db.execute(select(Command).where(Command.security_event_id.in_(ids))
                                 .order_by(Command.created_at))).scalars().all()
        commands = {c.security_event_id: c for c in rows}  # el ultimo gana
    out = []
    for e in events:
        item = SecurityEventOut.model_validate(e)
        item.host_name = names.get(e.host_id)
        cmd = commands.get(e.id)
        if cmd is not None:
            item.command_status, item.command_result = cmd.status, (cmd.result or "")[:300] or None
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
    if not auth.verify_totp(admin.mfa_secret, payload.mfa_code):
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


@router.post("/security-events/{event_id}/approve", dependencies=[Depends(require_admin)])
async def approve_security_event(event_id: str, db: AsyncSession = Depends(get_db)):
    event = (
        await db.execute(select(SecurityEvent).where(SecurityEvent.id == event_id))
    ).scalar_one_or_none()
    if event is None:
        raise HTTPException(status_code=404, detail="Evento no encontrado")
    if not event.suggested_action:
        raise HTTPException(status_code=400, detail="Este evento no tiene una accion sugerida")

    if event.suggested_action == "block_ip":
        payload = {"ip": event.source_ip}
    elif event.suggested_action == "kill_process":
        payload = {"pid": event.detail.get("pid"), "cmdline": event.detail.get("cmdline")}
    else:
        raise HTTPException(status_code=400, detail="Accion sugerida desconocida")

    command = Command(
        host_id=event.host_id,
        security_event_id=event.id,
        action=event.suggested_action,
        payload=payload,
    )
    db.add(command)
    event.status = "approved"
    await db.commit()
    return {"status": "ok", "command_id": str(command.id)}


@router.post("/security-events/{event_id}/dismiss", dependencies=[Depends(require_admin)])
async def dismiss_security_event(event_id: str, db: AsyncSession = Depends(get_db)):
    event = (
        await db.execute(select(SecurityEvent).where(SecurityEvent.id == event_id))
    ).scalar_one_or_none()
    if event is None:
        raise HTTPException(status_code=404, detail="Evento no encontrado")
    event.status = "dismissed"
    await db.commit()
    return {"status": "ok"}


@router.get("/blocked-ips", response_model=list[BlockedIPOut], dependencies=[Depends(get_current_user)])
async def list_blocked_ips(db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(BlockedIP).where(BlockedIP.unblocked_at.is_(None)).order_by(BlockedIP.blocked_at.desc())
    )
    names = await _host_names(db)
    out = []
    for b in result.scalars().all():
        item = BlockedIPOut.model_validate(b)
        geo = geoip.lookup(b.ip)
        item.host_name, item.country, item.iso = names.get(b.host_id), geo.country, geo.iso
        out.append(item)
    return out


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
