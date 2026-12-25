"""Limite de intentos fallidos de inicio de sesion por IP, en memoria.

El bloqueo por cuenta (LOGIN_MAX_ATTEMPTS) no frena a quien prueba muchas
cuentas distintas desde una IP, y deja a esa IP bloquear cuentas ajenas a
voluntad. Esto corta a la IP: mas de MAX_FAILURES fallos en WINDOW segundos
y sus intentos siguientes se rechazan (429) hasta que pase la ventana. Se
pierde al reiniciar el panel, a proposito: no es un bloqueo permanente.
"""

import ipaddress
import time
from collections import deque

from fastapi import HTTPException, Request

WINDOW = 600
MAX_FAILURES = 20

_failures: dict[str, deque] = {}


def client_ip(request: Request) -> str:
    """IP del visitante. Detras del tunel de Cloudflare la conexion llega
    desde la red interna de Docker y la IP real viene en CF-Connecting-IP;
    esa cabecera solo se cree si la conexion viene de una IP privada."""
    peer = request.client.host if request.client else ""
    forwarded = request.headers.get("cf-connecting-ip", "").strip()
    if forwarded:
        try:
            if ipaddress.ip_address(peer).is_private:
                ipaddress.ip_address(forwarded)
                return forwarded
        except ValueError:
            pass
    return peer or "desconocida"


def _recent(ip: str, now: float) -> deque:
    q = _failures.setdefault(ip, deque())
    while q and q[0] <= now - WINDOW:
        q.popleft()
    return q


def check(request: Request) -> None:
    """Llamar antes de comprobar credenciales: 429 si la IP ya agoto el cupo."""
    now = time.monotonic()
    ip = client_ip(request)
    q = _recent(ip, now)
    if len(q) >= MAX_FAILURES:
        wait = int(q[0] + WINDOW - now) + 1
        raise HTTPException(status_code=429, detail=f"Demasiados intentos fallidos desde tu IP. Espera {max(1, wait // 60)} min.",
                            headers={"Retry-After": str(wait)})


def failure(request: Request) -> None:
    now = time.monotonic()
    _recent(client_ip(request), now).append(now)
    if len(_failures) > 10000:  # tope de memoria: se descartan las IPs sin fallos recientes
        for ip in [k for k, v in _failures.items() if not v or v[-1] <= now - WINDOW]:
            _failures.pop(ip, None)


def reset() -> None:
    _failures.clear()
