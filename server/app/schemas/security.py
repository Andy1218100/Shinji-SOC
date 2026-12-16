from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import UUIDStr


class SecurityEventOut(BaseModel):
    id: UUIDStr
    host_id: UUIDStr
    kind: str
    severity: str
    source_ip: str | None
    detail: dict
    suggested_action: str | None
    status: str
    ai_summary: str | None
    ai_source: str | None = None
    audited_at: datetime | None = None
    audit_note: str | None = None
    geo_country: str | None
    geo_iso: str | None = None
    geo_city: str | None
    geo_lat: float | None
    geo_lon: float | None
    created_at: datetime
    decided_by: str | None = None
    decided_at: datetime | None = None
    # Del host y del comando que ejecuto la accion aprobada (si hubo): para
    # mostrar "IP bloqueada en AMP" o "fallo: ..." en vez de solo "approved".
    host_name: str | None = None
    command_status: str | None = None
    command_result: str | None = None
    command_duration: str | None = None  # texto: "5 min", "1 hora"...
    # Bloqueos de la IP en los ultimos 30 dias y la duracion que propone la
    # escalera para el proximo (services/blocking.py).
    block_previous: int = 0
    block_suggested: str | None = None
    allowlisted: bool = False  # la IP esta en la lista blanca: no se puede bloquear

    model_config = ConfigDict(from_attributes=True)


class AllowProcessRequest(BaseModel):
    """Marcar el programa de un evento como conocido (known_processes.py)."""
    mfa_code: str
    scope: str = Field(default="host", pattern="^(host|all)$")
    match_user: bool = True
    match_unit: bool = True


class KnownProcessOut(BaseModel):
    id: UUIDStr
    host_id: UUIDStr | None
    host_name: str | None = None
    kind: str
    process: str
    user: str | None
    unit: str | None
    created_by: str | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CommandOut(BaseModel):
    id: UUIDStr
    host_id: UUIDStr
    action: str
    payload: dict
    status: str

    model_config = ConfigDict(from_attributes=True)


class AllowedIPOut(BaseModel):
    id: UUIDStr
    network: str
    note: str | None
    source: str
    created_by: str | None
    created_at: datetime
    updated_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class AllowedIPCreate(BaseModel):
    network: str = Field(max_length=64)
    note: str | None = Field(default=None, max_length=200)
    mfa_code: str


class CommandResultIn(BaseModel):
    status: str  # done | failed
    result: str | None = None


class BlockedIPOut(BaseModel):
    id: UUIDStr
    host_id: UUIDStr
    ip: str
    reason: str | None
    blocked_at: datetime
    unblocked_at: datetime | None
    expires_at: datetime | None = None
    auto: bool = False
    decided_by: str | None = None
    # Bloqueos de esta IP en los ultimos 30 dias (con este) y el escalon que
    # sigue, para "Bloquear mas tiempo".
    previous: int = 0
    suggested: str | None = None
    host_name: str | None = None
    country: str | None = None
    iso: str | None = None

    model_config = ConfigDict(from_attributes=True)
