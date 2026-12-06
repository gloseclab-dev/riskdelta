"""Local-first application configuration loaded from isolated .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings with safe local-first defaults."""

    model_config = SettingsConfigDict(
        env_prefix="RISKDELTA_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["local", "test", "dev"] = "local"
    data_dir: Path = Path(".riskdelta")
    db_path: Path = Path(".riskdelta/riskdelta.db")
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"]
    )
    max_report_bytes: int = Field(default=50 * 1024 * 1024, ge=1024)
    max_json_depth: int = Field(default=64, ge=8, le=256)
    log_level: str = "INFO"

    # Local authentication & session defaults
    default_user: str = Field(default="riskdelta", min_length=1, max_length=64)
    default_password: str = Field(default="riskdelta", min_length=8, max_length=256)
    session_ttl_hours: int = Field(default=24, ge=1, le=720)
    cookie_secure: bool = False
    auth_rate_limit_max_attempts: int = Field(default=5, ge=1, le=100)
    auth_rate_limit_window_sec: int = Field(default=60, ge=5, le=3600)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings instance."""
    return Settings()
