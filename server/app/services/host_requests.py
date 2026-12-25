"""Pedidos del panel al servidor que lo aloja (scripts/panel_requests.sh).

El contenedor no tiene acceso al servidor (ni al socket de Docker): deja un
archivo en /app/data/requests (server/data/requests en el servidor) y una
unidad .path de systemd corre el script como root. Solo cuenta que el
archivo exista; el script no lee su contenido. El resultado vuelve en
https.status.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

REQUESTS_DIR = Path(os.environ.get("SHINJI_SOC_REQUESTS_DIR", "/app/data/requests"))


def watcher_installed() -> bool:
    """La unidad .path esta instalada (la escribe panel_requests.sh --install)."""
    return (REQUESTS_DIR / "watcher").is_file()


def https_state() -> dict:
    status = None
    try:
        data = json.loads((REQUESTS_DIR / "https.status").read_text(encoding="utf-8"))
        if isinstance(data, dict):
            status = {k: str(data.get(k, ""))[:300] for k in ("state", "message", "at")}
    except (OSError, ValueError):
        pass
    return {
        "pending": (REQUESTS_DIR / "https.request").exists(),
        "watcher": watcher_installed(),
        "status": status,
    }


def request_https() -> None:
    REQUESTS_DIR.mkdir(parents=True, exist_ok=True)
    (REQUESTS_DIR / "https.request").write_text(datetime.now(timezone.utc).isoformat(), encoding="utf-8")
