"""Утилиты для работы с DSN PostgreSQL."""

from __future__ import annotations

from app.core.constants import ASYNCPG_SCHEME, SQLALCHEMY_ASYNCPG_SCHEME


def asyncpg_dsn(database_url: str) -> str:
    """Преобразовать SQLAlchemy-DSN в DSN, понятный чистому asyncpg.

    asyncpg не принимает схему "postgresql+asyncpg://", ему нужна
    "postgresql://". Остальная часть URL не меняется.
    """
    if database_url.startswith(SQLALCHEMY_ASYNCPG_SCHEME):
        return ASYNCPG_SCHEME + database_url[len(SQLALCHEMY_ASYNCPG_SCHEME):]
    return database_url
