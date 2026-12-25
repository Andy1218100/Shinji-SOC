"""Arranque del panel (CMD del Dockerfile): uvicorn con o sin HTTPS.

Con SERVER_TLS=true, el puerto 8000 atiende HTTPS con el certificado de
/certs (lo crea scripts/tls_cert.sh y lo monta docker-compose.yml) y,
en el mismo puerto, HTTP sin cifrar: cada conexion se mira en su primer
byte (un saludo TLS empieza con 0x16). Por HTTP solo pasan los agentes y
el servidor MCP (core/security.py); a un navegador se lo manda a https://.
Asi, activar HTTPS no corta a los agentes instalados con http://, que se
pasan solos a https:// con su actualizacion automatica.

Si falta el certificado no arranca en HTTP "por las dudas": el panel
quedaria abierto sin cifrar sin que nadie lo note.
"""

import asyncio
import logging
import os
import socket
import ssl
import sys

import uvicorn

from app.core.config import settings

log = logging.getLogger("serve")

HOST = "0.0.0.0"
PORT = 8000


def uvicorn_options() -> dict:
    return {
        "host": HOST,
        "port": PORT,
        "timeout_graceful_shutdown": 10,
        # Sin "server: uvicorn": no hace falta anunciar que software es.
        "server_header": False,
    }


def tls_files() -> tuple[str, str] | None:
    """(certificado, clave) con SERVER_TLS=true; None sin HTTPS."""
    if not settings.server_tls:
        return None
    missing = [p for p in (settings.tls_cert_file, settings.tls_key_file) if not os.path.isfile(p)]
    if missing:
        raise SystemExit(
            "SERVER_TLS=true pero falta el certificado: " + ", ".join(missing)
            + ". En el servidor, en la carpeta del panel: sudo bash scripts/tls_cert.sh"
            " && sudo docker compose up -d server"
        )
    return settings.tls_cert_file, settings.tls_key_file


def ssl_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


class DualListener:
    """Acepta conexiones y le pasa cada una a uvicorn con o sin TLS segun
    su primer byte. La IP del cliente es la de la conexion, como siempre."""

    PEEK_TIMEOUT = 10

    def __init__(self, sock: socket.socket, create_protocol, ctx: ssl.SSLContext):
        self.sock = sock
        self._create_protocol = create_protocol
        self._ctx = ctx
        self._loop = asyncio.get_running_loop()
        self._pending: set[asyncio.Task] = set()
        self._task = self._loop.create_task(self._serve())

    async def _serve(self) -> None:
        while True:
            try:
                conn, _ = await self._loop.sock_accept(self.sock)
            except asyncio.CancelledError:
                raise
            except OSError as exc:  # por ejemplo, sin descriptores libres
                log.warning("No se pudo aceptar una conexion: %s", exc)
                await asyncio.sleep(0.1)
                continue
            task = self._loop.create_task(self._handle(conn))
            self._pending.add(task)
            task.add_done_callback(self._pending.discard)

    async def _peek(self, conn: socket.socket) -> bytes:
        fd = conn.fileno()
        ready = self._loop.create_future()
        self._loop.add_reader(fd, lambda: ready.done() or ready.set_result(None))
        try:
            await ready
        finally:
            self._loop.remove_reader(fd)
        return conn.recv(1, socket.MSG_PEEK)

    async def _handle(self, conn: socket.socket) -> None:
        conn.setblocking(False)
        try:
            first = await asyncio.wait_for(self._peek(conn), self.PEEK_TIMEOUT)
            if not first:
                conn.close()
                return
            if first == b"\x16":
                await self._loop.connect_accepted_socket(
                    self._create_protocol, conn, ssl=self._ctx, ssl_handshake_timeout=self.PEEK_TIMEOUT)
            else:
                await self._loop.connect_accepted_socket(self._create_protocol, conn)
        except asyncio.CancelledError:
            conn.close()
            raise
        except Exception:  # handshake fallido, cliente que se fue, etc.
            conn.close()

    def close(self) -> None:
        self._task.cancel()
        for task in list(self._pending):
            task.cancel()
        self.sock.close()

    async def wait_closed(self) -> None:
        return None


class DualServer(uvicorn.Server):
    """uvicorn.Server con DualListener en lugar de su socket propio."""

    def __init__(self, config: uvicorn.Config, ctx: ssl.SSLContext):
        super().__init__(config)
        self._ctx = ctx

    async def startup(self, sockets=None) -> None:
        await self.lifespan.startup()
        if self.lifespan.should_exit:
            self.should_exit = True
            return
        config = self.config

        def create_protocol(_loop=None):
            return config.http_protocol_class(
                config=config, server_state=self.server_state, app_state=self.lifespan.state, _loop=_loop)

        try:
            sock = socket.create_server((config.host, config.port), backlog=config.backlog)
        except OSError as exc:
            log.error(exc)
            await self.lifespan.shutdown()
            sys.exit(1)
        sock.setblocking(False)
        self.servers = [DualListener(sock, create_protocol, self._ctx)]
        log.info("Panel en https://%s:%d (y http, solo para agentes)", config.host, config.port)
        self.started = True


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    try:
        files = tls_files()
    except SystemExit as exc:
        print(exc, file=sys.stderr, flush=True)
        sys.exit(1)
    opts = uvicorn_options()
    if files is None:
        log.info("Panel en http://%s:%d", HOST, PORT)
        uvicorn.run("app.main:app", **opts)
        return
    config = uvicorn.Config("app.main:app", **opts)
    DualServer(config, ssl_context(*files)).run()


if __name__ == "__main__":
    main()
