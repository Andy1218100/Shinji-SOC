import asyncio
import logging
import os
from contextlib import asynccontextmanager
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from app.api import account, ai, alerts, audit, auth, config_api, setup, commands, dashboard, hosts, logs, metrics, security, users, vulnerabilities
from app.api.deps import Forbidden, NotAuthenticated
from app.core.config import settings
from app.core.db import Base, SessionLocal, engine, ensure_columns, ensure_hypertables
from app.core.security import SecurityMiddleware
from app.services import allowlist, app_settings, first_run, host_keys, netlists, retention
from app.services.alerting import run_forever as alerting_run_forever
from app.services.system_report import run_forever as system_report_run_forever
from app.services.vuln_scan import run_forever as vuln_scan_run_forever

logging.basicConfig(level=logging.INFO)


async def _connect_with_retry(max_attempts: int = 10, delay_seconds: float = 2.0) -> None:
    for attempt in range(1, max_attempts + 1):
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
                await ensure_columns(conn)
                await ensure_hypertables(conn)
                await retention.ensure_metrics_compression(conn)
                await host_keys.hash_plaintext_keys(conn)
            return
        except Exception as exc:
            if attempt == max_attempts:
                raise
            logging.warning(
                "No se pudo conectar a la base de datos (intento %s/%s): %s. Reintentando en %ss...",
                attempt, max_attempts, exc, delay_seconds,
            )
            await asyncio.sleep(delay_seconds)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await _connect_with_retry()
    # El .env montado manda sobre el entorno del contenedor (ver app_settings).
    app_settings.load_from_env_file()
    async with SessionLocal() as session:
        await first_run.on_startup(session)
    tasks = [
        asyncio.create_task(alerting_run_forever()),
        asyncio.create_task(vuln_scan_run_forever()),
        asyncio.create_task(system_report_run_forever()),
        asyncio.create_task(retention.run_forever()),
        asyncio.create_task(netlists.run_forever()),
        asyncio.create_task(allowlist.run_forever()),
    ]
    yield
    for task in tasks:
        task.cancel()


# Sin /docs, /redoc ni /openapi.json: describian toda la API a cualquiera
# que abriera el panel, sin iniciar sesion.
app = FastAPI(title="Shinji SOC", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SecurityMiddleware)
app.mount("/static", StaticFiles(directory="app/static"), name="static")


@app.get("/ca.crt", include_in_schema=False)
async def ca_certificate():
    """CA del certificado HTTPS propio (scripts/tls_cert.sh), para que los
    agentes y los navegadores confien en el panel. Es publica: no sirve para
    nada sin la clave, que no sale del servidor."""
    if not os.path.isfile(settings.tls_ca_file):
        return Response(status_code=404)
    return FileResponse(settings.tls_ca_file, media_type="application/x-x509-ca-cert",
                        filename="shinji-soc-ca.crt")


@app.exception_handler(NotAuthenticated)
async def handle_not_authenticated(request: Request, exc: NotAuthenticated):
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=401, content={"detail": "No autenticado"})
    next_path = quote(request.url.path)
    return RedirectResponse(f"/login?next={next_path}", status_code=303)


@app.exception_handler(Forbidden)
async def handle_forbidden(request: Request, exc: Forbidden):
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=403, content={"detail": "No autorizado para este rol"})
    return RedirectResponse("/", status_code=303)


app.include_router(dashboard.router)
app.include_router(hosts.router)
app.include_router(metrics.router)
app.include_router(alerts.router)
app.include_router(ai.router)
app.include_router(logs.router)
app.include_router(security.router)
app.include_router(commands.router)
app.include_router(auth.router)
app.include_router(vulnerabilities.router)
app.include_router(users.router)
app.include_router(audit.router)
app.include_router(config_api.router)
app.include_router(setup.router)
app.include_router(account.router)
