"""Конфигурация приложения на pydantic-settings: чтение .env + валидация.

Секреты — только в .env (в .gitignore). Значения по умолчанию допустимы
лишь для не-секретных полей; JWT-ключ и пароли БД обязательны.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import quote_plus

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.constants import (
    SMTP_FALLBACK_PORT,
    SMTP_FALLBACK_SECURITY,
    SMTP_FALLBACK_TIMEOUT_SECONDS,
)

JWT_SECRET_MIN_LENGTH = 32
JWT_PLACEHOLDER_MARKERS = ("change-me", "changeme", "secret", "замени")


class Settings(BaseSettings):
    """Все настройки приложения; источник — переменные окружения и .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "Cryptography App"
    app_env: str = "dev"
    debug: bool = True

    postgres_user: str = "cryptography_user"
    postgres_password: SecretStr
    postgres_db: str = "cryptography_db"
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    database_url: str = ""

    bootstrap_postgres_user: str = "postgres"
    bootstrap_postgres_password: SecretStr
    bootstrap_postgres_host: str = "localhost"
    bootstrap_postgres_port: int = 5432

    jwt_secret_key: SecretStr
    jwt_algorithm: str = "HS256"
    access_token_ttl_minutes: int = 30
    refresh_token_ttl_days: int = 7

    mail_backend: Literal["smtp", "console"] = "console"
    smtp_host: str = "smtp.mail.ru"
    smtp_port: int = SMTP_FALLBACK_PORT
    smtp_security: Literal["ssl", "starttls", "none"] = SMTP_FALLBACK_SECURITY
    smtp_login: str = ""
    smtp_password: SecretStr = SecretStr("")
    email_from: str = ""
    smtp_timeout_seconds: float = SMTP_FALLBACK_TIMEOUT_SECONDS

    otp_length: int = Field(default=6, ge=4, le=10)
    otp_ttl_seconds: int = Field(default=300, ge=30)
    otp_max_attempts: int = Field(default=3, ge=1, le=10)
    totp_issuer: str = "Cryptography App"

    password_salt_bytes: int = Field(default=32, ge=16)
    password_hash_iterations: int = Field(default=4096, ge=1000)
    recovery_codes_count: int = Field(default=10, ge=5, le=30)

    rsa_keystore_path: Path = Path("keystore/rsa_keys.jsonl")
    active_rsa_key_id: str = "rsa-2048-01"
    kuznechik_pool_path: Path = Path("keystore/kuznechik_pool.json")
    active_kuznechik_key_id: str = "K01"
    signature_key_path: Path = Path("keystore/signature_key.json")
    max_upload_size_mb: int = Field(default=5, ge=1, le=100)

    log_dir: Path = Path("logs")

    @field_validator("jwt_secret_key")
    @classmethod
    def _jwt_secret_strong(cls, value: SecretStr) -> SecretStr:
        """JWT-ключ: минимум 32 символа и не шаблонная заглушка."""
        raw = value.get_secret_value()
        if len(raw) < JWT_SECRET_MIN_LENGTH:
            raise ValueError(
                f"JWT_SECRET_KEY должен быть не короче {JWT_SECRET_MIN_LENGTH} символов"
            )
        lowered = raw.lower()
        if any(marker in lowered for marker in JWT_PLACEHOLDER_MARKERS):
            raise ValueError("JWT_SECRET_KEY похож на шаблон — сгенерируйте случайный ключ")
        return value

    @model_validator(mode="after")
    def _assemble_database_url(self) -> Settings:
        """Собрать DATABASE_URL из частей, если он не задан явно."""
        if not self.database_url:
            user = quote_plus(self.postgres_user)
            password = quote_plus(self.postgres_password.get_secret_value())
            self.database_url = (
                f"postgresql+asyncpg://{user}:{password}"
                f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
            )
        return self


@lru_cache
def get_settings() -> Settings:
    """Единственный экземпляр настроек на процесс (кэш lru_cache)."""
    return Settings()
