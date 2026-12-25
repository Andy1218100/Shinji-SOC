"""Arranque del panel (CMD del Dockerfile): uvicorn con o sin HTTPS.

Con SERVER_TLS=true sirve HTTPS en el puerto 8000 con el certificado de
/certs (lo crea scripts/tls_cert.sh y lo monta docker-compose.yml). Si
falta el certificado no arranca en HTTP "por las dudas": el panel quedaria
abierto sin cifrar sin que nadie lo note.
"""

import logging
import os
import sys

import uvicorn

from app.core.config import settings

log = logging.getLogger("serve")


def uvicorn_options() -> dict:
    opts = {
        "host": "0.0.0.0",
        "port": 8000,
        "timeout_graceful_shutdown": 10,
        # Sin "server: uvicorn": no hace falta anunciar que software es.
        "server_header": False,
    }
    if not settings.server_tls:
        return opts
    missing = [p for p in (settings.tls_cert_file, settings.tls_key_file) if not os.path.isfile(p)]
    if missing:
        raise SystemExit(
            "SERVER_TLS=true pero falta el certificado: " + ", ".join(missing)
            + ". En el servidor, en la carpeta del panel: sudo bash scripts/tls_cert.sh"
            " && sudo docker compose up -d server"
        )
    opts["ssl_certfile"] = settings.tls_cert_file
    opts["ssl_keyfile"] = settings.tls_key_file
    return opts


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    try:
        opts = uvicorn_options()
    except SystemExit as exc:
        print(exc, file=sys.stderr, flush=True)
        sys.exit(1)
    log.info("Panel en %s://0.0.0.0:8000", "https" if "ssl_certfile" in opts else "http")
    uvicorn.run("app.main:app", **opts)


if __name__ == "__main__":
    main()
