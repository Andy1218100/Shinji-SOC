"""Nucleo de autenticacion: hashing de contrasenas (argon2id), TOTP (MFA)
y tokens firmados (cookies de sesion y tokens de login en dos pasos).
Ningun secreto se guarda en texto plano; las contrasenas temporales que
genera el sistema se muestran una sola vez al admin que crea la cuenta.
"""

import hmac
import re
import secrets
import time

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from sqlalchemy import or_, update

from app.core.config import settings
from app.models.user import User

_hasher = PasswordHasher()

SESSION_COOKIE = "shinjisoc_session"
PENDING_COOKIE_MAX_AGE = 600  # 10 minutos para completar login/MFA/setup
MFA_CHANGE_MAX_AGE = 900  # 15 minutos para escanear el QR del telefono nuevo

# Codigos de respaldo: 10 caracteres de un alfabeto sin 0/O ni 1/I/L (50 bits).
RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
RECOVERY_CODE_COUNT = 10
RECOVERY_CODE_LENGTH = 10


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def generate_temp_password() -> str:
    """Contrasena temporal legible, para que el admin la pueda dictar o
    copiar una sola vez. El usuario la cambia en su primer login."""
    return secrets.token_urlsafe(9)


def generate_mfa_secret() -> str:
    return pyotp.random_base32()


def totp_uri(username: str, secret: str) -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name="Shinji SOC")


def verify_totp(secret: str, code: str) -> bool:
    """Solo para una clave que todavia no es de ninguna cuenta (primer
    super admin, telefono nuevo). Para la clave de una cuenta: check_totp."""
    return totp_step(secret, code) is not None


def totp_step(secret: str, code: str, now: float | None = None) -> int | None:
    """Paso de 30 s al que corresponde el codigo (se acepta uno antes y uno
    despues, por la hora del telefono), o None si no corresponde a ninguno."""
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    t = int(time.time() if now is None else now)
    base = t // totp.interval  # lo mismo que TOTP.timecode
    for offset in (0, -1, 1):
        if hmac.compare_digest(totp.generate_otp(base + offset), code):
            return base + offset
    return None


async def check_totp(db, user: User, code: str) -> bool:
    """Codigo de la app de una cuenta, de un solo uso: un codigo ya aceptado
    (o uno anterior a el) se rechaza. La marca se guarda con un UPDATE
    condicional, asi dos peticiones a la vez con el mismo codigo no pasan
    las dos."""
    step = totp_step(user.mfa_secret, code)
    if step is None:
        return False
    result = await db.execute(
        update(User)
        .where(User.id == user.id, or_(User.mfa_last_step.is_(None), User.mfa_last_step < step))
        .values(mfa_last_step=step)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        return False
    user.mfa_last_step = step
    await db.commit()
    return True


def close_sessions(user: User) -> None:
    """Invalida todas las cookies de sesion de la cuenta (hay que hacer
    commit). Para seguir con la sesion actual, emitir una cookie nueva."""
    user.session_epoch = (user.session_epoch or 0) + 1


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Codigos legibles con guion al medio: XXXXX-XXXXX."""
    half = RECOVERY_CODE_LENGTH // 2
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(RECOVERY_CODE_LENGTH))
        codes.append(f"{raw[:half]}-{raw[half:]}")
    return codes


def normalize_recovery_code(code: str) -> str | None:
    """Sin espacios ni guiones y en mayusculas; None si no tiene la forma de
    un codigo de respaldo (asi un codigo TOTP no se compara contra ellos)."""
    raw = re.sub(r"[\s-]", "", code or "").upper()
    if len(raw) != RECOVERY_CODE_LENGTH or any(c not in RECOVERY_ALPHABET for c in raw):
        return None
    return raw


def _serializer(salt: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(settings.session_secret_key, salt=salt)


def issue_session_token(user_id: str, role: str, epoch: int = 0) -> str:
    return _serializer("session").dumps({"user_id": user_id, "role": role, "e": epoch})


def read_session_token(token: str) -> dict | None:
    try:
        return _serializer("session").loads(token, max_age=settings.session_max_age_seconds)
    except (BadSignature, SignatureExpired):
        return None


def issue_pending_token(user_id: str, stage: str) -> str:
    """stage: 'setup' (primer login, falta password+MFA) o 'mfa' (falta codigo)."""
    return _serializer("pending-auth").dumps({"user_id": user_id, "stage": stage})


def read_pending_token(token: str, expected_stage: str) -> str | None:
    try:
        data = _serializer("pending-auth").loads(token, max_age=PENDING_COOKIE_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    if data.get("stage") != expected_stage:
        return None
    return data.get("user_id")


def issue_mfa_change_token(user_id: str, secret: str) -> str:
    """Clave MFA nueva pendiente de confirmar (cambio de telefono). Va en un
    token firmado, no en la base: hasta confirmar el codigo sigue valiendo la
    clave anterior."""
    return _serializer("mfa-change").dumps({"u": user_id, "s": secret})


def read_mfa_change_token(token: str, user_id: str) -> str | None:
    try:
        data = _serializer("mfa-change").loads(token, max_age=MFA_CHANGE_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    return data.get("s") if data.get("u") == user_id else None
