from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class PermissionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str | None = None
    service_id: UUID
    is_active: bool
    metadata_json: str | None = None


class ServiceCreate(BaseModel):
    identifier: str = Field(min_length=1, max_length=100, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    name: str = Field(min_length=1, max_length=150)
    description: str | None = Field(default=None, max_length=500)
    permission_config_path: str = Field(min_length=1)


class ServiceRead(ServiceCreate):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    is_active: bool
    deleted_at: datetime | None = None


class ServiceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=150)
    description: str | None = Field(default=None, max_length=500)
    permission_config_path: str | None = Field(default=None, min_length=1)


class UserRoleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    user_id: UUID
    role_id: UUID
    assigned_at: datetime


class UserRoleAssignment(BaseModel):
    user_id: UUID
    role_id: UUID


class ServiceActiveUpdate(BaseModel):
    active: bool


class AuthorizationCheckRequest(BaseModel):
    user_id: UUID
    permission: str = Field(
        min_length=1,
        max_length=150,
        pattern=r"^auth\.[a-z0-9]+(?:[._-][a-z0-9]+)+$",
    )


class AuthorizationCheckResponse(BaseModel):
    allowed: bool


class RoleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    level: int = Field(default=0, ge=0, le=20)

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        return value.strip()


class RoleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    level: int | None = Field(default=None, ge=0, le=20)

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str | None) -> str | None:
        return value.strip() if value is not None else None


class RoleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str | None = None
    level: int = 0
    is_active: bool
    deleted_at: datetime | None = None


class MyRoleRead(BaseModel):
    role_id: UUID | None = None
    role_name: str | None = None
    level: int = 0
    permissions: list[str] = Field(default_factory=list)
