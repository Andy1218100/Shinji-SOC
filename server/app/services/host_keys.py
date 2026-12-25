"""API keys de los hosts: en la base solo queda su SHA-256.

La key se muestra una sola vez, al crear el host (o al instalar el agente
del propio panel); con un respaldo de la base o una lectura de la tabla no
se puede hacer pasar a nadie por un agente. SHA-256 sin sal alcanza: la key
son 24 bytes al azar, no una contrasena que se pueda adivinar.
"""

import hashlib
import secrets

from sqlalchemy import text

HASHED = "^[0-9a-f]{64}$"  # una key en claro nunca tuvo esta forma (eran 48 hex)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def new_key() -> tuple[str, str]:
    """(key para el agente, hash para la base)."""
    key = secrets.token_hex(24)
    return key, hash_key(key)


async def hash_plaintext_keys(conn) -> None:
    """Al arrancar: las keys de antes de este cambio, todavia en claro, se
    reemplazan por su hash. Los agentes no notan nada (mandan la misma)."""
    await conn.execute(text(
        "UPDATE hosts SET api_key = encode(sha256(convert_to(api_key, 'UTF8')), 'hex') "
        f"WHERE api_key !~ '{HASHED}'"
    ))
