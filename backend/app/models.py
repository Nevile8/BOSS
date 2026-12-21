import enum
from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class Role(enum.StrEnum):
    """Roles de BOSS. El valor se guarda tal cual en la base."""

    admin = "admin"
    analista = "analista"
    dueno_app = "dueno_app"
    aprobador = "aprobador"
    auditor = "auditor"


ROLE_LABELS = {
    Role.admin: "Administración",
    Role.analista: "Analista de seguridad",
    Role.dueno_app: "Dueño de aplicación",
    Role.aprobador: "Aprobador (delegado de ciberseguridad o CISO)",
    Role.auditor: "Auditor (solo lectura)",
}


class Environment(enum.StrEnum):
    produccion = "produccion"
    staging = "staging"
    desarrollo = "desarrollo"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    title: Mapped[str | None] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(20), default=Role.analista.value)
    team: Mapped[str | None] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    apps: Mapped[list["App"]] = relationship(back_populates="owner")


class Service(Base):
    """Servicio de negocio (p. ej. Pagos). `essential` marca un servicio esencial según la Ley 21.663."""

    __tablename__ = "services"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    description: Mapped[str | None] = mapped_column(Text)
    essential: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    apps: Mapped[list["App"]] = relationship(back_populates="service")


class App(Base):
    """Aplicación del inventario. Es la unidad a la que llegan hallazgos y eventos eBPF."""

    __tablename__ = "apps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id", ondelete="RESTRICT"))
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    team: Mapped[str | None] = mapped_column(String(120))
    environment: Mapped[str] = mapped_column(String(20), default=Environment.produccion.value)
    language: Mapped[str | None] = mapped_column(String(40))
    version: Mapped[str | None] = mapped_column(String(60))
    repository: Mapped[str | None] = mapped_column(String(300))
    # Namespace de Kubernetes donde corre; sirve para cruzar eventos eBPF (paso 2).
    k8s_namespace: Mapped[str | None] = mapped_column(String(120))
    internet_facing: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    service: Mapped[Service] = relationship(back_populates="apps")
    owner: Mapped[User | None] = relationship(back_populates="apps")

    @property
    def essential(self) -> bool:
        return bool(self.service and self.service.essential)


class AuditEvent(Base):
    """Registro de acciones de usuarios (login, importaciones, cambios de configuración)."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    actor: Mapped[str] = mapped_column(String(254))
    action: Mapped[str] = mapped_column(String(60), index=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    ip: Mapped[str | None] = mapped_column(String(64))


class Meta(Base):
    """Pares clave/valor de la instalación (p. ej. qué conjunto de datos demo está cargado)."""

    __tablename__ = "meta"

    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
