"""Общие фикстуры для тестов Агента 3.

БД — aiosqlite в памяти (модели совместимы; JSONB заменён на JSON для
тестовой среды). Keystore Кузнечика генерируется детерминированно.
"""

from __future__ import annotations

import json
import secrets
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio
from sqlalchemy import JSON, TypeDecorator
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models.base import Base


class CompatJSON(TypeDecorator):
    """В тестах SQLite заменяем PostgreSQL-специфичные типы на JSON."""

    impl = JSON
    cache_ok = True


def _patch_jsonb_for_sqlite() -> None:
    from app.models.audit_log import AuditLog

    col = AuditLog.__table__.c["details"]
    col.type = CompatJSON()  # LargeBinary/BLOB в sqlite поддерживается


@pytest.fixture(scope="session")
def keystore_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Пулы ключей во временной директории (Кузнечик — 2 ключа)."""
    root = tmp_path_factory.mktemp("keystore")
    pool = {
        "enc": {"K01": secrets.token_hex(32), "K02": secrets.token_hex(32)},
        "mac": {"K01": secrets.token_hex(32), "K02": secrets.token_hex(32)},
    }
    (root / "kuznechik_pool.json").write_text(json.dumps(pool), encoding="utf-8")
    return root


@pytest.fixture()
def settings(keystore_dir: Path) -> Settings:
    """Настройки для тестов: секреты-заглушки, пути в tmp."""
    return Settings(
        postgres_password="test",  # type: ignore[call-arg]
        bootstrap_postgres_password="test",  # type: ignore[call-arg]
        jwt_secret_key="x" * 48,  # type: ignore[call-arg]
        database_url="sqlite+aiosqlite:///:memory:",
        kuznechik_pool_path=keystore_dir / "kuznechik_pool.json",
        rsa_keystore_path=keystore_dir / "rsa_keys.jsonl",
        signature_key_path=keystore_dir / "signature_key.json",
        active_kuznechik_key_id="K01",
        max_upload_size_mb=2,
    )


@pytest_asyncio.fixture()
async def session(settings: Settings) -> AsyncIterator[AsyncSession]:
    """In-memory SQLite: таблицы создаются на каждый тест."""
    _patch_jsonb_for_sqlite()
    engine = create_async_engine(
        "sqlite+aiosqlite://", poolclass=StaticPool, echo=False
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as sess:
        yield sess
    await engine.dispose()


def make_user(session: AsyncSession, rank: str = "user") -> Any:
    """Синхронное создание объекта User (добавляет вызывающий)."""
    from app.models.user import User

    return User(
        id=uuid.uuid4(),
        login=f"u{secrets.token_hex(3)}",
        email=f"{secrets.token_hex(4)}@example.com",
        password_hash="00" * 64,
        salt="00" * 32,
        rank=rank,
        token_version=0,
    )
