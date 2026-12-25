import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_admin, require_superadmin
from app.services import first_run
from app.core.db import get_db
from app.models.alert import Alert
from app.models.host import Host, HostOutage
from app.models.metric import Metric
from app.models.user import User
from app.core.config import settings
from app.services import availability, geoip, tls_info

router = APIRouter(tags=["dashboard"])
templates = Jinja2Templates(directory="app/templates")

# El navegador cachea agresivamente los estaticos (sin esto, un cambio de
# CSS o JS no se ve hasta un hard-refresh manual -- paso varias veces
# durante el desarrollo). Se usa la fecha de modificacion del archivo
# como version: cambia sola en cada deploy, sin tocar nada a mano.
def _mtime_version(*path_parts: str) -> int:
    try:
        return int(os.path.getmtime(os.path.join("app", *path_parts)))
    except OSError:
        return 0


templates.env.globals["css_version"] = _mtime_version("static", "css", "app.css")
templates.env.globals["js_version"] = _mtime_version("static", "js", "app.js")
templates.env.globals["theme_css_version"] = _mtime_version("static", "css", "theme-evangelion.css")


def ui_theme() -> str:
    """Tema elegido en Configuracion; se lee en cada pagina (cambia en caliente)."""
    return "evangelion" if settings.ui_theme == "evangelion" else "clasico"


templates.env.globals["ui_theme"] = ui_theme


def csp_nonce(request) -> str:
    """Nonce de la Content-Security-Policy de esta respuesta (lo pone
    core/security.SecurityMiddleware). Cada <script> de las plantillas lo
    lleva; sin el, el navegador no lo ejecuta."""
    return getattr(getattr(request, "state", None), "csp_nonce", "") or ""


templates.env.globals["csp_nonce"] = csp_nonce


def host_status(metric: Metric | None) -> str:
    if metric is None:
        return "idle"
    values = [v for v in (metric.cpu_percent, metric.mem_percent, metric.disk_percent) if v is not None]
    if not values:
        return "idle"
    peak = max(values)
    if peak >= 90:
        return "crit"
    if peak >= 75:
        return "warn"
    return "ok"


@router.get("/")
async def index(request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)):
    hosts = (await db.execute(select(Host).order_by(Host.name))).scalars().all()

    now = datetime.now(timezone.utc)
    since, _ = availability.last_days(30, now)
    latest_by_host = {}
    status_by_host = {}
    offline_by_host = {}
    uptime_by_host = {}
    for host in hosts:
        metric = (
            await db.execute(
                select(Metric).where(Metric.host_id == host.id).order_by(Metric.ts.desc()).limit(1)
            )
        ).scalar_one_or_none()
        latest_by_host[host.id] = metric
        offline = availability.is_offline(host.last_seen, now, settings.host_offline_seconds)
        offline_by_host[host.id] = offline
        # Sin reportar manda sobre las metricas: las ultimas ya no son actuales.
        status_by_host[host.id] = "crit" if offline else host_status(metric)
        uptime_by_host[host.id] = (await availability.uptime(db, host, since, now))["percent"]

    alerts = (
        await db.execute(select(Alert).where(Alert.status == "firing").order_by(Alert.triggered_at.desc()))
    ).scalars().all()
    host_name_by_id = {host.id: host.name for host in hosts}
    outages = [
        {"host": host_name_by_id.get(o.host_id, o.host_id), "started_at": o.started_at,
         "ago": availability.duration_text((now - o.started_at).total_seconds())}
        for o in (await db.execute(
            select(HostOutage).where(HostOutage.ended_at.is_(None)).order_by(HostOutage.started_at)
        )).scalars().all()
    ]

    # HTTPS con la CA propia: el comando del agente descarga /ca.crt y lo
    # compara con este hash antes de confiar en el.
    agent_ca = None
    if user.is_admin and settings.server_tls:
        tls = tls_info.info()
        if tls.get("local_ca") and tls.get("ca_sha256"):
            agent_ca = {"sha256": tls["ca_sha256"], "names": [n.lower() for n in tls.get("names", [])]}

    return templates.TemplateResponse(
        request, "index.html",
        {
            "agent_ca": agent_ca,
            "hosts": hosts,
            "latest": latest_by_host,
            "status_by_host": status_by_host,
            "offline_by_host": offline_by_host,
            "uptime_by_host": uptime_by_host,
            "outages": outages,
            "causes": availability.CAUSES,
            "alerts": alerts,
            "host_name_by_id": host_name_by_id,
            "active_nav": "monitoreo",
            "user": user,
        },
    )


@router.get("/hosts/{host_id}")
async def host_detail(
    request: Request, host_id: str, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
):
    host = (await db.execute(select(Host).where(Host.id == host_id))).scalar_one_or_none()
    return templates.TemplateResponse(
        request, "host.html", {"host": host, "active_nav": "monitoreo", "user": user}
    )


@router.get("/security")
async def security_page(request: Request, user: User = Depends(get_current_user)):
    return templates.TemplateResponse(
        request, "security.html",
        {
            "active_nav": "seguridad",
            "user": user,
            "geoip_configured": geoip.is_configured(),
        },
    )


@router.get("/vulnerabilities")
async def vulnerabilities_page(request: Request, user: User = Depends(get_current_user)):
    return templates.TemplateResponse(
        request, "vulnerabilities.html", {"active_nav": "vulnerabilidades", "user": user}
    )


@router.get("/settings")
async def settings_page(request: Request, user: User = Depends(require_superadmin)):
    return templates.TemplateResponse(request, "settings.html", {"active_nav": "configuracion", "user": user})


@router.get("/account")
async def account_page(request: Request, user: User = Depends(get_current_user)):
    return templates.TemplateResponse(request, "account.html", {"active_nav": "cuenta", "user": user})


@router.get("/users")
async def users_page(request: Request, user: User = Depends(require_admin)):
    return templates.TemplateResponse(
        request, "users.html", {"active_nav": "usuarios", "user": user}
    )


@router.get("/login")
async def login_page(request: Request, db: AsyncSession = Depends(get_db)):
    if not await first_run.users_exist(db):
        return RedirectResponse("/setup", status_code=303)
    return templates.TemplateResponse(request, "login.html", {})


@router.get("/setup")
async def setup_page(request: Request, db: AsyncSession = Depends(get_db)):
    """Primera instalacion. Con usuarios ya creados no se muestra nunca mas."""
    if await first_run.users_exist(db):
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(request, "setup.html", {})
