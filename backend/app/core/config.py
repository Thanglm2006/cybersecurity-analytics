from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    dw_dsn: str = "postgresql://dw_user:dw_password@localhost:5432/unsw_nb15"
    cors_origins: str = "http://localhost:5200,http://localhost:5201,https://dw.caelestial.store,https://dw-design.caelestial.cv"
    query_timeout_ms: int = 15_000

    model_config = SettingsConfigDict(env_prefix="DW_API_", env_file=".env", extra="ignore")

    @property
    def allowed_origins(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
