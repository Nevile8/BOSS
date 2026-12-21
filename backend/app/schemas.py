import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models import Environment, Role
from app.security import MIN_PASSWORD_LENGTH

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
APP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,119}$")


def _email(v: str) -> str:
    v = v.strip().lower()
    if not EMAIL_RE.match(v) or len(v) > 254:
        raise ValueError("Correo no válido")
    return v


class Orm(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------- auth ----------
class LoginIn(BaseModel):
    email: str
    password: str = Field(min_length=1, max_length=200)

    _v = field_validator("email")(_email)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(max_length=200)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=200)


# ---------- users ----------
class UserOut(Orm):
    id: int
    email: str
    name: str
    title: str | None
    role: Role
    team: str | None
    active: bool
    created_at: datetime
    last_login_at: datetime | None


class UserCreate(BaseModel):
    email: str
    name: str = Field(min_length=2, max_length=120)
    title: str | None = Field(default=None, max_length=120)
    role: Role
    team: str | None = Field(default=None, max_length=120)
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=200)

    _v = field_validator("email")(_email)


class UserUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    title: str | None = Field(default=None, max_length=120)
    role: Role | None = None
    team: str | None = Field(default=None, max_length=120)
    active: bool | None = None
    password: str | None = Field(default=None, min_length=MIN_PASSWORD_LENGTH, max_length=200)


class UserBrief(Orm):
    id: int
    name: str
    email: str
    team: str | None


# ---------- services ----------
class ServiceIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    essential: bool = False


class ServiceOut(Orm):
    id: int
    name: str
    description: str | None
    essential: bool
    app_count: int = 0


# ---------- apps ----------
class AppIn(BaseModel):
    name: str
    description: str | None = Field(default=None, max_length=2000)
    service_id: int
    owner_id: int | None = None
    team: str | None = Field(default=None, max_length=120)
    environment: Environment = Environment.produccion
    language: str | None = Field(default=None, max_length=40)
    version: str | None = Field(default=None, max_length=60)
    repository: str | None = Field(default=None, max_length=300)
    k8s_namespace: str | None = Field(default=None, max_length=120)
    internet_facing: bool = False

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip().lower()
        if not APP_NAME_RE.match(v):
            raise ValueError("Usa minúsculas, números, punto, guion o guion bajo (p. ej. pagos-api)")
        return v


class AppOut(Orm):
    id: int
    name: str
    description: str | None
    service: ServiceOut
    owner: UserBrief | None
    team: str | None
    environment: Environment
    language: str | None
    version: str | None
    repository: str | None
    k8s_namespace: str | None
    internet_facing: bool
    essential: bool
    updated_at: datetime


class CsvImportResult(BaseModel):
    created: int
    updated: int
    services_created: int
    errors: list[str]


# ---------- demo / misc ----------
class DemoDataset(BaseModel):
    key: str
    name: str
    description: str


class DemoLoadIn(BaseModel):
    dataset: str


class AuditOut(Orm):
    id: int
    ts: datetime
    actor: str
    action: str
    detail: dict
    ip: str | None


class Summary(BaseModel):
    apps: int
    services: int
    essential_services: int
    apps_in_essential: int
    apps_without_owner: int
    users: int
    dataset: str | None
