"""Version del agente que corresponde a este panel.

Es el hash SHA-256 de agent/install.sh del repositorio del panel (montado
en el contenedor, ver docker-compose.yml). Los agentes con actualizacion
automatica (agent/update_agent.sh) bajan el instalador de GitHub y solo lo
instalan si su hash coincide con este: un panel sin actualizar deja a sus
agentes en su misma version, y quien controle el panel no puede hacerles
instalar otro codigo (solo frenar la actualizacion).
"""

import hashlib
import os

from app.core.config import settings

_cache: dict = {"key": None, "value": None}


def installer_sha256() -> str | None:
    path = settings.agent_installer_path
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = (st.st_mtime_ns, st.st_size, st.st_ino)
    if _cache["key"] != key:
        with open(path, "rb") as fh:
            data = fh.read()
        # Una copia de trabajo en Windows puede tener CRLF; en GitHub es LF.
        _cache["value"] = hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()
        _cache["key"] = key
    return _cache["value"]
