from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_host
from app.core.db import get_db
from app.models.host import Host
from app.models.security import Command
from app.schemas.security import CommandOut, CommandResultIn
from app.core.config import settings
from app.services import agent_version, blocking, tls_info, vuln_scan

router = APIRouter(prefix="/api/v1", tags=["commands"])


@router.get("/agent/version")
async def agent_installer_version(host: Host = Depends(get_current_host)):
    """Que version del agente tiene este panel (la usa la actualizacion
    automatica de los agentes). Con HTTPS y el certificado de la CA de la
    instalacion, tambien la huella de esa CA: un agente que todavia llega
    por http:// baja /ca.crt, comprueba que sea esta y se pasa a https://."""
    out = {"installer_sha256": agent_version.installer_sha256()}
    if settings.server_tls:
        tls = tls_info.info()
        if tls.get("local_ca") and tls.get("ca_sha256"):
            out["https_ca_sha256"] = tls["ca_sha256"]
    return out


@router.get("/commands/pending", response_model=list[CommandOut])
async def pending_commands(
    host: Host = Depends(get_current_host),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Command).where(Command.host_id == host.id, Command.status == "pending")
    )
    commands = result.scalars().all()
    for command in commands:
        command.status = "sent"
    await db.commit()
    return [CommandOut.model_validate(c) for c in commands]


@router.post("/commands/{command_id}/result")
async def report_command_result(
    command_id: str,
    payload: CommandResultIn,
    host: Host = Depends(get_current_host),
    db: AsyncSession = Depends(get_db),
):
    command = (await db.execute(select(Command).where(Command.id == command_id))).scalar_one_or_none()
    if command is None or command.host_id != host.id:
        raise HTTPException(status_code=404, detail="Comando no encontrado")

    command.status = payload.status
    command.result = payload.result
    command.completed_at = datetime.now(timezone.utc)

    if command.action == "send_inventory" and payload.status != "done":
        # Agente viejo ("accion desconocida") o fallo al mandar: el panel deja
        # de mostrar "esperando inventario" y avisa.
        vuln_scan.inventory_request_failed(str(host.id), f"el agente no pudo mandar el inventario: {payload.result or ''}"[:200])

    if command.action == "block_ip" and payload.status == "done":
        await blocking.on_block_done(db, host, command)

    await db.commit()
    return {"status": "ok"}
