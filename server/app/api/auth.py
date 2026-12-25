from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.config import settings
from app.core.db import get_db
from app.models.user import User
from app.schemas.auth import LoginRequest, LoginResponse, MeResponse, MfaVerifyRequest, SetupRequest
from app.services import auth, login_throttle, recovery

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

GENERIC_LOGIN_ERROR = "Usuario o contrasena invalidos"
MIN_PASSWORD_LENGTH = 10
_DUMMY_HASH = auth.hash_password("shinji-soc-usuario-inexistente")


def cookie_secure(request: Request) -> bool:
    """Secure siempre que se entra por HTTPS (el propio del panel o un
    tunel que avisa con X-Forwarded-Proto/CF-Visitor), aunque
    SESSION_COOKIE_SECURE este en false. Ese ajuste la fuerza tambien en
    los demas casos."""
    if settings.session_cookie_secure or request.url.scheme == "https":
        return True
    return request.headers.get("x-forwarded-proto", "").lower() == "https" \
        or '"scheme":"https"' in request.headers.get("cf-visitor", "").replace(" ", "")


def _set_session_cookie(request: Request, response: Response, user: User) -> None:
    token = auth.issue_session_token(str(user.id), user.role, user.session_epoch or 0)
    response.set_cookie(
        auth.SESSION_COOKIE,
        token,
        max_age=settings.session_max_age_seconds,
        httponly=True,
        samesite="lax",
        secure=cookie_secure(request),
        path="/",
    )


def _is_locked(user: User) -> bool:
    return bool(user.locked_until and user.locked_until > datetime.now(timezone.utc))


async def _register_failure(db: AsyncSession, user: User) -> None:
    user.failed_attempts += 1
    if user.failed_attempts >= settings.login_max_attempts:
        user.locked_until = datetime.now(timezone.utc) + timedelta(seconds=settings.login_lockout_seconds)
        user.failed_attempts = 0
    await db.commit()


async def _register_success(db: AsyncSession, user: User) -> None:
    user.failed_attempts = 0
    user.locked_until = None
    user.last_login = datetime.now(timezone.utc)
    await db.commit()


@router.post("/login", response_model=LoginResponse)
async def login(payload: LoginRequest, request: Request, db: AsyncSession = Depends(get_db)):
    login_throttle.check(request)
    user = (await db.execute(select(User).where(User.username == payload.username))).scalar_one_or_none()

    # Mismo mensaje generico exista o no el usuario, para no confirmar usernames.
    if user is None or not user.active:
        # Mismo trabajo que con una cuenta real: sin esto, lo rapido de la
        # respuesta decia si el usuario existe.
        auth.verify_password(payload.password, _DUMMY_HASH)
        login_throttle.failure(request)
        raise HTTPException(status_code=401, detail=GENERIC_LOGIN_ERROR)

    if _is_locked(user):
        raise HTTPException(status_code=423, detail="Cuenta bloqueada temporalmente por varios intentos fallidos")

    if not auth.verify_password(payload.password, user.password_hash):
        login_throttle.failure(request)
        await _register_failure(db, user)
        raise HTTPException(status_code=401, detail=GENERIC_LOGIN_ERROR)

    if user.must_set_password or not user.mfa_enabled:
        pending = auth.issue_pending_token(str(user.id), "setup")
        return LoginResponse(
            stage="setup",
            pending_token=pending,
            otpauth_uri=auth.totp_uri(user.username, user.mfa_secret),
            mfa_secret=user.mfa_secret,
        )

    pending = auth.issue_pending_token(str(user.id), "mfa")
    return LoginResponse(stage="mfa", pending_token=pending)


@router.post("/setup")
async def complete_setup(payload: SetupRequest, request: Request, response: Response,
                         db: AsyncSession = Depends(get_db)):
    login_throttle.check(request)
    user_id = auth.read_pending_token(payload.pending_token, "setup")
    if not user_id:
        raise HTTPException(status_code=401, detail="Sesion de login expirada, inicia sesion de nuevo")

    user = await db.get(User, user_id)
    if user is None or not user.active:
        raise HTTPException(status_code=401, detail="Sesion de login expirada, inicia sesion de nuevo")

    if len(payload.new_password) < MIN_PASSWORD_LENGTH:
        raise HTTPException(status_code=422, detail=f"La contrasena debe tener al menos {MIN_PASSWORD_LENGTH} caracteres")

    if _is_locked(user):
        raise HTTPException(status_code=423, detail="Cuenta bloqueada temporalmente por varios intentos fallidos")

    if not await auth.check_totp(db, user, payload.mfa_code):
        login_throttle.failure(request)
        await _register_failure(db, user)
        raise HTTPException(status_code=401, detail="Codigo MFA invalido")

    user.password_hash = auth.hash_password(payload.new_password)
    user.must_set_password = False
    user.mfa_enabled = True
    # Contrasena nueva: las sesiones que hubiera con la anterior se cierran.
    auth.close_sessions(user)
    codes = await recovery.replace_codes(db, user)
    await _register_success(db, user)

    _set_session_cookie(request, response, user)
    return {"status": "ok", "recovery_codes": codes}


@router.post("/mfa/verify")
async def verify_mfa(payload: MfaVerifyRequest, request: Request, response: Response,
                     db: AsyncSession = Depends(get_db)):
    login_throttle.check(request)
    user_id = auth.read_pending_token(payload.pending_token, "mfa")
    if not user_id:
        raise HTTPException(status_code=401, detail="Sesion de login expirada, inicia sesion de nuevo")

    user = await db.get(User, user_id)
    if user is None or not user.active:
        raise HTTPException(status_code=401, detail="Sesion de login expirada, inicia sesion de nuevo")

    if _is_locked(user):
        raise HTTPException(status_code=423, detail="Cuenta bloqueada temporalmente por varios intentos fallidos")

    used_recovery = False
    if not await auth.check_totp(db, user, payload.code):
        # Un codigo de respaldo cuenta igual que un codigo de la app para el
        # bloqueo por intentos fallidos.
        if not await recovery.use_code(db, user, payload.code):
            login_throttle.failure(request)
            await _register_failure(db, user)
            raise HTTPException(status_code=401, detail="Codigo invalido")
        used_recovery = True

    await _register_success(db, user)  # tambien guarda el codigo de respaldo como usado
    _set_session_cookie(request, response, user)
    if used_recovery:
        left, _ = await recovery.counts(db, user.id)
        return {"status": "ok", "used_recovery_code": True, "recovery_codes_left": left}
    return {"status": "ok"}


@router.post("/logout")
async def logout(request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    """Cierra la sesion tambien en el servidor: la cookie deja de valer
    aunque alguien la haya copiado. Cierra las de los otros dispositivos de
    la cuenta tambien (una sola epoca por cuenta)."""
    data = auth.read_session_token(request.cookies.get(auth.SESSION_COOKIE, ""))
    if data:
        user = await db.get(User, data.get("user_id"))
        if user is not None and data.get("e", 0) == (user.session_epoch or 0):
            auth.close_sessions(user)
            await db.commit()
    response.delete_cookie(auth.SESSION_COOKIE, path="/", secure=cookie_secure(request), httponly=True, samesite="lax")
    return {"status": "ok"}


@router.get("/me", response_model=MeResponse)
async def me(user: User = Depends(get_current_user)):
    return MeResponse(id=str(user.id), username=user.username, role=user.role)
