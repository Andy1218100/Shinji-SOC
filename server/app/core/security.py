"""Cabeceras de seguridad y proteccion contra CSRF para todas las respuestas.

- CSP con nonce: solo corren los <script> de las plantillas (cada uno lleva
  nonce="{{ request.state.csp_nonce }}") y los de las bibliotecas de la
  lista. Un script inyectado (XSS) no tiene el nonce y no corre.
- Origen: una peticion que cambia algo (POST, PUT, PATCH, DELETE) con un
  Origin o Referer de otro sitio se rechaza. Es lo que frena el CSRF; antes
  solo lo hacia SameSite=Lax. Los agentes y los scripts no mandan Origin y
  no se ven afectados.
- HSTS solo cuando la conexion llega por HTTPS.
- Con SERVER_TLS=true, el puerto 8000 tambien atiende HTTP (app/serve.py)
  para los agentes que todavia apuntan a http://: por HTTP solo pasa lo
  que trae la API key de un agente o el token del servidor MCP, y la CA
  (/ca.crt, que se comprueba por su huella). A un navegador se lo manda a
  https://, salvo que ya venga por HTTPS a traves de un proxy (Cloudflare
  Tunnel, por ejemplo), para no hacer un bucle de redirecciones.
"""

import json
import secrets
from urllib.parse import urlsplit

from starlette.datastructures import MutableHeaders

from app.core.config import settings

SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}

# Bibliotecas que cargan las plantillas desde un CDN (version fija en cada
# plantilla) y el mapa de seguridad.
CDN_SCRIPTS = "https://cdn.jsdelivr.net https://unpkg.com"
CDN_STYLES = "https://fonts.googleapis.com https://unpkg.com https://cdn.jsdelivr.net"
MAP_TILES = "https://server.arcgisonline.com"


def content_security_policy(nonce: str) -> str:
    return "; ".join((
        "default-src 'self'",
        f"script-src 'self' 'nonce-{nonce}' {CDN_SCRIPTS}",
        # 'unsafe-inline' en estilos: las plantillas y Leaflet usan style="".
        # Un estilo inyectado no ejecuta codigo.
        f"style-src 'self' 'unsafe-inline' {CDN_STYLES}",
        "font-src 'self' data: https://fonts.gstatic.com",
        f"img-src 'self' data: blob: {MAP_TILES} https://unpkg.com https://cdn.jsdelivr.net",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ))


BASE_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
# 180 dias, sin includeSubDomains: el panel no decide por los demas
# subdominios del dueno. Un navegador ignora HSTS si el certificado da error.
HSTS = "max-age=15552000"


def _header(scope, name: bytes) -> str:
    for key, value in scope.get("headers") or []:
        if key == name:
            return value.decode("latin-1")
    return ""


def same_origin(scope) -> bool:
    """False si la peticion trae un Origin o Referer de otro sitio. Sin
    ninguno de los dos (agentes, curl) se acepta: un navegador siempre
    manda Origin en un POST, y en uno de otro sitio no se puede quitar."""
    host = _header(scope, b"host").strip().lower()
    origin = _header(scope, b"origin").strip()
    source = origin or _header(scope, b"referer").strip()
    if not source:
        return True
    if source == "null":  # sandbox o Referrer-Policy no-referrer en otro sitio
        return False
    return bool(host) and urlsplit(source).netloc.lower() == host


def behind_https_proxy(scope) -> bool:
    """La conexion llega por HTTP, pero el navegador entro por HTTPS a un
    proxy (Cloudflare Tunnel o uno propio) que la reenvia sin cifrar."""
    proto = _header(scope, b"x-forwarded-proto").split(",")[0].strip().lower()
    visitor = _header(scope, b"cf-visitor").replace(" ", "").lower()
    return proto == "https" or '"scheme":"https"' in visitor


def needs_https_redirect(scope) -> bool:
    if not settings.server_tls or scope.get("scheme") != "http":
        return False
    if _header(scope, b"x-api-key") or _header(scope, b"x-audit-token"):
        return False  # agente o servidor MCP con http:// (ver docstring)
    if scope.get("path") == "/ca.crt" or behind_https_proxy(scope):
        return False
    return True


async def _redirect_to_https(scope, send) -> None:
    host = _header(scope, b"host").strip()
    if not host:
        await send({"type": "http.response.start", "status": 400, "headers": [(b"content-length", b"0")]})
        await send({"type": "http.response.body", "body": b""})
        return
    target = "https://" + host + (scope.get("raw_path") or scope.get("path", "/").encode()).decode("latin-1")
    if scope.get("query_string"):
        target += "?" + scope["query_string"].decode("latin-1")
    # 308: el navegador repite la misma peticion (metodo y cuerpo) por HTTPS.
    await send({"type": "http.response.start", "status": 308, "headers": [
        (b"location", target.encode("latin-1")), (b"content-length", b"0"), (b"cache-control", b"no-store"),
    ]})
    await send({"type": "http.response.body", "body": b""})


class SecurityMiddleware:
    """Middleware ASGI puro (no BaseHTTPMiddleware): no interfiere con el
    stream de eventos en vivo (SSE) de Seguridad."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if needs_https_redirect(scope):
            await _redirect_to_https(scope, send)
            return

        if scope["method"] not in SAFE_METHODS and not same_origin(scope):
            body = json.dumps({"detail": "Peticion de otro sitio rechazada"}).encode()
            await send({"type": "http.response.start", "status": 403, "headers": [
                (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
            ]})
            await send({"type": "http.response.body", "body": body})
            return

        nonce = secrets.token_urlsafe(18)
        scope.setdefault("state", {})["csp_nonce"] = nonce
        https = scope.get("scheme") == "https"
        path = scope.get("path", "")

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for key, value in BASE_HEADERS.items():
                    headers.setdefault(key, value)
                if https:
                    headers.setdefault("Strict-Transport-Security", HSTS)
                ctype = headers.get("content-type", "")
                if ctype.startswith("text/html"):
                    headers["Content-Security-Policy"] = content_security_policy(nonce)
                if not path.startswith("/static/") and "cache-control" not in headers:
                    # Paginas y API con datos de la sesion: que no queden en la
                    # cache del navegador ni de un proxy.
                    headers["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_with_headers)
