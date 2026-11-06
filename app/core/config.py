from uuid import UUID

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://localhost:5432/access_control"
    permission_config_root: str = "."
    default_role_id: UUID | None = None
    bootstrap_admin_user_id: UUID | None = None

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
