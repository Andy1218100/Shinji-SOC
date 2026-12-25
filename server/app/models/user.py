import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # superadmin | admin | viewer

    mfa_secret: Mapped[str] = mapped_column(String(64))  # base32, generado al crear la cuenta
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    must_set_password: Mapped[bool] = mapped_column(Boolean, default=True)

    active: Mapped[bool] = mapped_column(Boolean, default=True)

    # Paso de 30 s del ultimo codigo de la app aceptado: el mismo codigo no
    # sirve dos veces (antes valia durante ~90 s para cualquiera que lo viera).
    mfa_last_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # Sube cuando se cierran las sesiones de la cuenta desde el servidor: las
    # cookies con una epoca anterior dejan de valer (ver deps.get_current_user).
    session_epoch: Mapped[int] = mapped_column(Integer, default=0, server_default="0")

    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_login: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    @property
    def is_admin(self) -> bool:
        """superadmin tambien es admin: puede todo lo que puede un admin."""
        return self.role in ("admin", "superadmin")

    @property
    def is_superadmin(self) -> bool:
        return self.role == "superadmin"


class MfaRecoveryCode(Base):
    """Codigos de respaldo de un solo uso, para entrar sin el telefono. Se
    guardan con hash (argon2, igual que las contrasenas): el texto se
    muestra una sola vez, al generarlos."""

    __tablename__ = "mfa_recovery_codes"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), index=True)
    code_hash: Mapped[str] = mapped_column(String(255))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
