"""Cabeceras de seguridad y proteccion contra CSRF para todas las respuestas.

- CSP con nonce: solo corren los <script> de las plantillas (cada uno lleva
  nonce="{{ request.state.csp_nonce }}") y los de las bibliotecas de la
  lista. Un script inyectado (XSS) no tiene el nonce y no corre.
- Origen: una peticion que cambia algo (POST, PUT, PATCH, DELETE) con un
  Origin o Referer de otro sitio se rechaza. Es lo que frena el CSRF; antes
  solo lo hacia SameSite=Lax. Los agentes y los scripts no mandan Origin y
  no se ven afectados.
- HSTS solo cuando la conexion llega por HTTPS.
"""

import json
import secrets
from urllib.parse import urlsplit

from starlette.datastructures import MutableHeaders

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


class SecurityMiddleware:
    """Middleware ASGI puro (no BaseHTTPMiddleware): no interfiere con el
    stream de eventos en vivo (SSE) de Seguridad."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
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
