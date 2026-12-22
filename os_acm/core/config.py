import os
from uuid import UUID

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: str
    database_url: str = Field(validation_alias="ACM_DATABASE_URL")
    permission_config_root: str = "."
    # Comma-separated "owner/repository" entries; "owner/*" allows every repository of an owner.
    permission_source_allowed_repositories: str = (
        "LA-Lets/auth,LA-Lets/access_control,LA-Lets/oms,"
        "slime306-sky/oms,slime306-sky/face_verification"
    )
    permission_source_allowed_branches: str = "main"
    default_role_id: UUID | None = None
    bootstrap_admin_user_id: UUID | None = None
    authorization_token: SecretStr | None = Field(
        default=None,
        validation_alias="ACM_AUTHORIZATION_TOKEN",
    )

    model_config = SettingsConfigDict(env_file=".env", extra="ignore", validate_default=True)

    @field_validator("app_env")
    @classmethod
    def validate_app_env(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"development", "test", "production"}:
            raise ValueError("APP_ENV must be development, test, or production.")
        return normalized

    @field_validator("database_url", mode="before")
    @classmethod
    def validate_acm_database_url(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("ACM_DATABASE_URL must be configured; no fallback database is used.")
        value = value.strip()
        if os.getenv("APP_ENV", "").strip().lower() == "production" and value.startswith("sqlite"):
            raise ValueError("Production requires a configured remote database, not SQLite.")
        if value.startswith("postgres://"):
            return value.replace("postgres://", "postgresql+asyncpg://", 1)
        if value.startswith("postgresql://"):
            return value.replace("postgresql://", "postgresql+asyncpg://", 1)
        if isinstance(value, str):
            if value.startswith("sqlite://") and not value.startswith("sqlite+aiosqlite://"):
                return "sqlite+aiosqlite://" + value[len("sqlite://") :]
        return value


settings = Settings()
