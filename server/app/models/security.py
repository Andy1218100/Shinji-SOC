import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("hosts.id"), index=True)

    kind: Mapped[str] = mapped_column(String(32))  # path_scan | brute_force | process_anomaly | ssh_brute_force | pve_brute_force | login_after_failures | new_listener | service_outbound | malicious_connection | waf_attack
    severity: Mapped[str] = mapped_column(String(16), default="warning")  # info|warning|critical
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)  # evidencia cruda (rutas, cmdline, etc.)

    suggested_action: Mapped[str | None] = mapped_column(String(32), nullable=True)  # block_ip|kill_process
    # open|approved|dismissed|allowed (allowed: proceso conocido, services/known_processes.py)
    status: Mapped[str] = mapped_column(String(16), default="open")

    ai_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Auditoria externa (services/audit.py): quien escribio ai_summary
    # ("ia_local" o "claude") y cuando lo reviso el auditor.
    ai_source: Mapped[str | None] = mapped_column(String(16), nullable=True)
    audited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    audit_note: Mapped[str | None] = mapped_column(Text, nullable=True)

    geo_country: Mapped[str | None] = mapped_column(String(64), nullable=True)
    geo_iso: Mapped[str | None] = mapped_column(String(2), nullable=True)  # codigo de pais (bandera)
    geo_city: Mapped[str | None] = mapped_column(String(128), nullable=True)
    geo_lat: Mapped[float | None] = mapped_column(Float, nullable=True)
    geo_lon: Mapped[float | None] = mapped_column(Float, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # Quien aprobo, descarto o marco como conocido el evento, y cuando
    # (para el reporte del incidente).
    decided_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Command(Base):
    __tablename__ = "commands"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("hosts.id"), index=True)
    security_event_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("security_events.id"), nullable=True
    )

    action: Mapped[str] = mapped_column(String(32))  # block_ip|unblock_ip|kill_process
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|done|failed

    result: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class BlockedIP(Base):
    __tablename__ = "blocked_ips"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("hosts.id"), index=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    blocked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    unblocked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Vence aca (services/blocking.py manda el desbloqueo). Sin valor: bloqueo
    # anterior a la duracion, que fail2ban soltaba a la hora.
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    auto: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    decided_by: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AllowedIP(Base):
    """Lista blanca: IPs o rangos que el panel nunca bloquea solo y que no se
    pueden bloquear a mano sin quitarlos antes (services/allowlist.py)."""

    __tablename__ = "allowed_ips"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    network: Mapped[str] = mapped_column(String(64), unique=True)  # 203.0.113.10 o 198.51.100.0/24
    note: Mapped[str | None] = mapped_column(String(200), nullable=True)
    source: Mapped[str] = mapped_column(String(16), default="manual")  # manual | panel_publico
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuthAttempt(Base):
    """Intentos de login (SSH y web de Proxmox) que manda el agente ya
    parseados. Ventana corta para detectar fuerza bruta; se purgan segun
    RETENTION_REQUESTS_DAYS (ver services/retention.py)."""

    __tablename__ = "auth_attempts"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("hosts.id"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    service: Mapped[str] = mapped_column(String(8))  # ssh | pve
    outcome: Mapped[str] = mapped_column(String(16))  # failed | accepted | invalid_user
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    method: Mapped[str | None] = mapped_column(String(32), nullable=True)


class IngestedRequest(Base):
    """Ventana corta de requests crudas para scoring de IDS (fuerza bruta / escaneo)."""

    __tablename__ = "ingested_requests"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("hosts.id"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    method: Mapped[str | None] = mapped_column(String(16), nullable=True)
    path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)


class HostListener(Base):
    """Puertos en escucha conocidos de cada host (los manda conn_watch.py del
    agente). El primer envio es la linea base: no genera eventos. Despues,
    un puerto nuevo abre un evento una sola vez; si el puerto se cierra y
    vuelve a abrir, no se repite."""

    __tablename__ = "host_listeners"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("hosts.id"), index=True)
    proto: Mapped[str] = mapped_column(String(8))
    port: Mapped[int] = mapped_column(Integer)
    address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user: Mapped[str | None] = mapped_column(String(64), nullable=True)
    process: Mapped[str | None] = mapped_column(String(64), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class KnownProcess(Base):
    """Programa que normalmente abre puertos o conexiones (lo marca un admin
    desde un evento). Sus eventos nuevos quedan como "info" en el historial,
    sin notificacion ni resumen de IA, salvo que haya senales de intrusion
    (services/known_processes.py)."""

    __tablename__ = "known_processes"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("hosts.id"), nullable=True,
                                                      index=True)  # None: todos los hosts
    kind: Mapped[str] = mapped_column(String(32))  # new_listener | service_outbound
    process: Mapped[str] = mapped_column(String(64))
    user: Mapped[str | None] = mapped_column(String(64), nullable=True)
    unit: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AttackHit(Base):
    """Cada intento hostil visto (fallo de login SSH/Proxmox, peticion que
    supero el WAF, ruta de escaner), con su origen geolocalizado: es lo que
    alimenta el mapa de ataques en vivo. Un evento de seguridad agrupa
    muchos de estos. Se purgan segun RETENTION_REQUESTS_DAYS."""

    __tablename__ = "attack_hits"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("hosts.id"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    service: Mapped[str] = mapped_column(String(16))  # SSH | PROXMOX | WEB | WAF
    outcome: Mapped[str] = mapped_column(String(16))  # fallido | bloqueado | detectado
    info: Mapped[str | None] = mapped_column(String(200), nullable=True)  # usuario, regla o ruta
    country: Mapped[str | None] = mapped_column(String(64), nullable=True)
    iso: Mapped[str | None] = mapped_column(String(2), nullable=True)
    lat: Mapped[float | None] = mapped_column(Float, nullable=True)
    lon: Mapped[float | None] = mapped_column(Float, nullable=True)
