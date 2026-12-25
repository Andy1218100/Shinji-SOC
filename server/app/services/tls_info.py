"""Estado del HTTPS propio del panel, para Configuracion y para el comando
de instalacion de los agentes."""

import hashlib
import os
import re
import ssl
from datetime import datetime, timezone

from app.core.config import settings

_PEM = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def _decode(path: str) -> dict | None:
    """Campos del primer certificado del archivo. ssl._ssl._test_decode_cert
    es interno de CPython pero estable desde hace anos; asi no hace falta
    otra dependencia solo para leer un certificado."""
    try:
        return ssl._ssl._test_decode_cert(path)  # noqa: SLF001
    except Exception:
        return None


def _name(parts) -> str:
    return ", ".join(f"{k}={v}" for rdn in parts or () for k, v in rdn)


def _fingerprint(path: str) -> str | None:
    try:
        pem = _PEM.search(open(path, "rb").read())
    except OSError:
        return None
    if not pem:
        return None
    der = ssl.PEM_cert_to_DER_cert(pem.group(0).decode())
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def ca_file_sha256() -> str | None:
    """Hash del archivo /ca.crt tal cual se descarga: el comando de
    instalacion del agente lo compara antes de confiar en el."""
    try:
        return hashlib.sha256(open(settings.tls_ca_file, "rb").read()).hexdigest()
    except OSError:
        return None


def info() -> dict:
    out = {"enabled": settings.server_tls, "cert_present": os.path.isfile(settings.tls_cert_file)}
    cert = _decode(settings.tls_cert_file) if out["cert_present"] else None
    ca = _decode(settings.tls_ca_file) if os.path.isfile(settings.tls_ca_file) else None
    if cert:
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        out.update({
            "subject": _name(cert.get("subject")),
            "issuer": _name(cert.get("issuer")),
            "not_after": not_after.isoformat(),
            "days_left": (not_after - datetime.now(timezone.utc)).days,
            "names": [v for _, v in cert.get("subjectAltName", ())],
            "fingerprint": _fingerprint(settings.tls_cert_file),
            # Firmado por la CA de esta instalacion (scripts/tls_cert.sh) o uno
            # propio (Let's Encrypt, de la empresa...).
            "local_ca": bool(ca) and cert.get("issuer") == ca.get("subject"),
        })
    if ca:
        out["ca_subject"] = _name(ca.get("subject"))
        out["ca_sha256"] = ca_file_sha256()
    return out
