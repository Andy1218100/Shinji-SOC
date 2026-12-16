import asyncio
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import SessionLocal
from app.models.host import Host
from app.models.system_report import SystemReport
from app.schemas.logs import SystemReportIn
from app.services import ai, audit

logger = logging.getLogger("system_report")


def _join_capped(items: list[str], limit: int, empty: str) -> str:
    """Corta listas largas antes de mandarlas a la IA. Un host real puede
    tener decenas de logs (ej. debug logs de ifupdown2 con timestamp en el
    nombre, uno por cada vez que cambio la red) -- meter los 40 enteros en
    el prompt no le suma nada util al resumen y en la practica hizo que el
    modelo chico (qwen2.5:3b en CPU) tardara mas de los 120s de timeout,
    dejando el intento de resumen simplemente fallido."""
    if not items:
        return empty
    shown = ", ".join(items[:limit])
    extra = len(items) - limit
    return f"{shown} (y {extra} mas)" if extra > 0 else shown


def _build_prompt(host: Host, payload: SystemReportIn) -> str:
    lines = [
        f"Host: {host.name} ({host.hostname}).",
        f"Sistema operativo: {payload.os_name or 'desconocido'}"
        + (f" (kernel {payload.kernel})" if payload.kernel else "") + ".",
    ]
    if payload.cpu_count or payload.mem_total_mb or payload.disk_total_gb:
        lines.append(
            "Hardware: "
            + (f"{payload.cpu_count} CPUs, " if payload.cpu_count else "")
            + (f"{payload.mem_total_mb:.0f} MB de RAM, " if payload.mem_total_mb else "")
            + (f"{payload.disk_total_gb:.0f} GB de disco." if payload.disk_total_gb else "")
        )
    lines.append(
        "Servicios detectados corriendo: "
        + _join_capped(payload.services, 15, "ninguno reconocido") + "."
    )
    if payload.listening_ports:
        ports = [f"{p.port}" + (f" ({p.process})" if p.process else "") for p in payload.listening_ports]
        lines.append(f"Puertos en escucha ({len(ports)} en total): {_join_capped(ports, 20, '')}.")
    lines.append(
        f"Logs de acceso web que el agente va a vigilar ({len(payload.log_paths)} en total): "
        + _join_capped(payload.log_paths, 10, "ninguno encontrado") + "."
        + (f" Encontro ademas {payload.other_log_paths_total or len(payload.other_log_paths)} logs que no son "
           "de acceso web (del sistema o de aplicaciones): no se leen, porque el detector solo entiende logs de "
           "acceso de nginx/Apache." if (payload.other_log_paths_total or payload.other_log_paths) else "")
    )
    if payload.waf_mode:
        lines.append(
            f"Tiene el WAF de Shinji SOC (nginx con reglas OWASP CRS) en modo "
            f"{'bloqueo' if payload.waf_mode == 'bloqueo' else 'solo deteccion, que registra sin bloquear'}, "
            f"protegiendo: {_join_capped(payload.waf_sites, 10, 'ningun sitio todavia')}."
        )
    if payload.unreadable_log_paths:
        lines.append(
            f"Logs que se encontraron pero el agente NO tiene permiso de leer "
            f"({len(payload.unreadable_log_paths)} en total): "
            + _join_capped(payload.unreadable_log_paths, 10, "") + ". "
            "El administrador deberia darle permiso de lectura al usuario del agente sobre esos archivos."
        )
    if payload.denied_log_dirs:
        lines.append(
            f"Carpetas que el agente ni siquiera pudo abrir para buscar logs adentro "
            f"({len(payload.denied_log_dirs)} en total): "
            + _join_capped(payload.denied_log_dirs, 10, "") + ". "
            "Puede haber logs invisibles ahi dentro (comun en apps que guardan todo bajo un "
            "directorio con permisos cerrados, ej. un directorio oculto propio)."
        )
    lines.append(
        "Cuentas de servicio que el agente va a vigilar por posible webshell/RCE: "
        + _join_capped(payload.service_accounts, 15, "ninguna encontrada") + "."
    )

    return (
        "Sos un asistente de seguridad de infraestructura. A partir de estos datos reales "
        "de un servidor recien conectado, escribi un informe breve (4-6 frases, en espanol) "
        "que explique que tipo de servidor parece ser, que deberia vigilar el administrador, "
        "y si algo te llama la atencion (puertos abiertos no habituales, falta de logs para "
        "vigilar, etc.). No inventes datos que no te di; si falta informacion, decilo.\n\n"
        + "\n".join(lines)
    )


async def _rules(db: AsyncSession) -> str:
    """Reglas que dejo el auditor externo para los informes de host."""
    return audit.rules_text(await audit.active_rules(db, "host_report"), None)


async def save_report(db: AsyncSession, host: Host, payload: SystemReportIn) -> SystemReport:
    """Guarda lo que mando el agente. El informe de IA va aparte
    (summarize_later): el agente no espera a la IA."""
    report = (
        await db.execute(select(SystemReport).where(SystemReport.host_id == host.id))
    ).scalar_one_or_none()
    if report is None:
        report = SystemReport(host_id=host.id)
        db.add(report)
    report.raw = payload.model_dump()
    await db.commit()
    await db.refresh(report)
    return report


# Un informe de IA por host a la vez, fuera del pedido del agente. Antes el
# ingreso esperaba a la IA: el agente espera 30 s (agent/main.py) y la IA en
# CPU puede tardar mas, asi que daba el envio por fallido y lo reenviaba al
# minuto; cada reenvio sumaba otro informe a la cola de Ollama, ninguno
# terminaba en 120 s y el ciclo no se cortaba (visto en un host real: Ollama
# al 600 % y 19 ReadTimeout en 30 min).
_running: dict[str, asyncio.Task] = {}
_again: set[str] = set()


def summarize_later(host_id) -> asyncio.Task:
    """Genera el informe de IA del host en segundo plano. Si ya hay uno en
    curso, no lanza otro: al terminar se repite una sola vez con el ultimo
    informe guardado, por muchos envios que hayan llegado mientras."""
    key = str(host_id)
    task = _running.get(key)
    if task is not None:
        _again.add(key)
        return task
    task = asyncio.create_task(_summarize_until_current(host_id))
    _running[key] = task
    return task


def summarizing(host_id) -> bool:
    return str(host_id) in _running


async def _summarize_until_current(host_id) -> None:
    key = str(host_id)
    try:
        while True:
            _again.discard(key)
            await _summarize_once(host_id)
            if key not in _again:
                return
    finally:
        _again.discard(key)
        _running.pop(key, None)


async def _summarize_once(host_id) -> bool:
    """Arma el prompt, pide el informe sin tener una conexion a la base
    abierta mientras la IA trabaja, y lo guarda si el host sigue existiendo."""
    async with SessionLocal() as db:
        row = (
            await db.execute(
                select(SystemReport, Host).join(Host, Host.id == SystemReport.host_id)
                .where(SystemReport.host_id == host_id)
            )
        ).first()
        if row is None:
            return False
        report, host = row
        name = host.name
        prompt = _build_prompt(host, SystemReportIn.model_validate(report.raw)) + await _rules(db)

    try:
        summary = await ai.ask(prompt)
    except Exception:
        # No dejar el resumen de un informe anterior mostrado como si fuera
        # vigente -- mejor mostrar "no se pudo generar" (ver host.html) que
        # un texto desactualizado y potencialmente ya incorrecto. Lo vuelve
        # a intentar retry_missing_summaries.
        logger.exception("No se pudo generar el informe de IA para %s", name)
        summary = None

    async with SessionLocal() as db:
        report = (
            await db.execute(select(SystemReport).where(SystemReport.host_id == host_id))
        ).scalar_one_or_none()
        if report is None:
            return False  # el host se borro mientras la IA trabajaba
        report.ai_summary = summary
        if summary is not None:
            report.ai_source, report.audited_at, report.audit_note = "ia_local", None, None
        await db.commit()
    if summary is not None:
        logger.info("Informe de IA generado para %s", name)
    return summary is not None


# El agente reenvia el informe una vez al dia: si la IA fallo (timeout,
# respuesta invalida), el host quedaba hasta 24 h sin resumen.
RETRY_INTERVAL_SECONDS = 1800
FIRST_RETRY_DELAY_SECONDS = 120


async def retry_missing_summaries() -> None:
    async with SessionLocal() as db:
        host_ids = (
            await db.execute(select(SystemReport.host_id).where(SystemReport.ai_summary.is_(None)))
        ).scalars().all()
    for host_id in host_ids:
        if summarizing(host_id):
            continue  # ya lo esta generando un envio del agente
        await summarize_later(host_id)


async def run_forever() -> None:
    await asyncio.sleep(FIRST_RETRY_DELAY_SECONDS)
    while True:
        try:
            await retry_missing_summaries()
        except Exception:
            logger.exception("Fallo el reintento de informes de IA")
        try:
            from app.services import backups

            await backups.check_stale()
        except Exception:
            logger.exception("Fallo la revision de respaldos")
        await asyncio.sleep(RETRY_INTERVAL_SECONDS)
