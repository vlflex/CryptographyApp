"""Общие фикстуры для тестов.
PostgreSQL в тестовой среде может отсутствовать, поэтому используется
in-memory SQLite: JSONB отображается на TEXT через компилятор-хук, UUID и
DateTime с SQLAlchemy 2.0 работают нативно. Mail-бэкенд подменяется
RecordingMailBackend — тесты читают коды из памяти, не трогая SMTP/логи.
"""

from __future__ import annotations

import json
import os
import secrets
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import JSON, TypeDecorator
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.main import create_app
from app.models.base import Base


# Обязательные переменные окружения задаются ДО импорта app.core.config:
# Settings требует POSTGRES_PASSWORD/JWT_SECRET_KEY даже в тестах.
os.environ.setdefault(
    "JWT_SECRET_KEY", "kz9Qh2Tv7Lm4Xs8Rd1Fn6Jp0Yw3Bc5Gt7Ne2Ma9Uq4Ih6Ks8Lz1Xc3Vb5Nm7Qr0T"
)
os.environ.setdefault("POSTGRES_PASSWORD", "test")
os.environ.setdefault("BOOTSTRAP_POSTGRES_PASSWORD", "test")
os.environ.setdefault("MAIL_BACKEND", "console")


@compiles(JSONB, "sqlite")
def _jsonb_sqlite(type_: JSONB, compiler: object, **kw: object) -> str:
    """Отрисовать колонку JSONB как TEXT для диалекта SQLite (тесты без PG)."""
    return "TEXT"


class CompatJSON(TypeDecorator):
    """В тестах SQLite заменяем PostgreSQL-специфичные типы на JSON."""

    impl = JSON
    cache_ok = True


def json_dumps(value: object) -> str:
    """Сериализатор JSON для SQLite: ensure_ascii=False (кириллица в аудите)."""
    return json.dumps(value, ensure_ascii=False, default=str)


def _patch_jsonb_for_sqlite() -> None:
    """Патчим тип колонки details в AuditLog для SQLite."""
    from app.models.audit_log import AuditLog

    col = AuditLog.__table__.c["details"]
    col.type = CompatJSON()


class RecordingMailBackend:
    """Mail-бэкенд для тестов: хранит (email, code, purpose) без отправки."""

    def __init__(self) -> None:
        """Пустой журнал отправленных писем."""
        self.sent: list[tuple[str, str, str]] = []

    async def send_otp(self, email: str, code: str, purpose: str) -> None:
        """Запомнить письмо; последний код для purpose — через last_code()."""
        self.sent.append((email, code, purpose))

    def last_code(self, purpose: str) -> str:
        """Последний отправленный код заданного назначения."""
        for _email, code, p in reversed(self.sent):
            if p == purpose:
                return code
        raise AssertionError(f"Код purpose={purpose} не отправлялся")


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
    """Настройки для тестов: секреты-заглушки, пути в tmp, быстрый PBKDF2."""
    return Settings(
        jwt_secret_key="kz9Qh2Tv7Lm4Xs8Rd1Fn6Jp0Yw3Bc5Gt7Ne2Ma9Uq4Ih6Ks8Lz1Xc3Vb5Nm7Qr0T",
        postgres_password="test",
        bootstrap_postgres_password="test",
        mail_backend="console",
        otp_ttl_seconds=300,
        otp_max_attempts=3,
        password_hash_iterations=1000,
        access_token_ttl_minutes=30,
        refresh_token_ttl_days=7,
        database_url="sqlite+aiosqlite:///:memory:",
        kuznechik_pool_path=keystore_dir / "kuznechik_pool.json",
        rsa_keystore_path=keystore_dir / "rsa_keys.jsonl",
        signature_key_path=keystore_dir / "signature_key.json",
        active_kuznechik_key_id="K01",
        max_upload_size_mb=2,
    )


@pytest.fixture
async def engine():
    """In-memory SQLite: одна общая база на фикстуру (StaticPool)."""
    eng = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
        json_serializer=json_dumps,
        json_deserializer=json.loads,
    )
    import app.models  # noqa: F401  регистрация всех таблиц в Base.metadata

    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield eng
    await eng.dispose()


@pytest.fixture
async def session_factory(engine):
    """Фабрика асинхронных сессий поверх тестового движка."""
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest_asyncio.fixture()
async def session(session_factory) -> AsyncIterator[AsyncSession]:
    """In-memory SQLite: таблицы создаются на каждый тест."""
    _patch_jsonb_for_sqlite()
    async with session_factory() as sess:
        yield sess


@pytest.fixture
async def client(session_factory, settings):
    """AsyncClient к приложению; state задан вручную, lifespan не запускается."""
    app = create_app()
    mail = RecordingMailBackend()
    app.state.settings = settings
    app.state.session_factory = session_factory
    app.state.mail_backend = mail
    app.state.test_mail = mail
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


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