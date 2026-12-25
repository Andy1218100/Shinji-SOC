"""Tareas de administracion desde el servidor, para scripts/install.sh.

  docker compose exec -T server python -m app.cli local-host NOMBRE
      Da de alta (o reusa) el host NOMBRE para el agente del propio panel y
      escribe en la salida una API key nueva para el. Si el host ya existia,
      la key anterior deja de servir.

  docker compose exec -T server python -m app.cli hosts
      Cantidad de hosts dados de alta.

No pasa por la API: corre dentro del contenedor, con acceso directo a la
base, y solo lo puede usar quien ya es root en el servidor.
"""

import asyncio
import sys

from sqlalchemy import func, select

from app.core.db import SessionLocal
from app.models.host import Host
from app.services import host_keys


async def local_host(name: str) -> str:
    async with SessionLocal() as db:
        host = (await db.execute(select(Host).where(Host.name == name))).scalar_one_or_none()
        key, key_hash = host_keys.new_key()
        if host is None:
            host = Host(name=name, hostname=name, api_key=key_hash)
            db.add(host)
        else:
            host.api_key = key_hash
        await db.commit()
        return key


async def count_hosts() -> int:
    async with SessionLocal() as db:
        return (await db.execute(select(func.count()).select_from(Host))).scalar_one()


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "local-host" and 0 < len(argv[1]) <= 255:
        print(asyncio.run(local_host(argv[1])))
        return 0
    if argv == ["hosts"]:
        print(asyncio.run(count_hosts()))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
