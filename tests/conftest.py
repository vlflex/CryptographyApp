"""Общая инфраструктура тестов: SQLite (aiosqlite) + FastAPI ASGI-клиент.

PostgreSQL в тестовой среде может отсутствовать, поэтому 3FA проверяется на
in-memory SQLite: JSONB отображается на TEXT через компилятор-хук, UUID и
DateTime с SQLAlchemy 2.0 работают нативно. Mail-бэкенд подменяется
RecordingMailBackend — тесты читают коды из памяти, не трогая SMTP/логи.
"""

from __future__ import annotations

import json
import os

# Обязательные переменные окружения задаются ДО импорта app.core.config:
# Settings требует POSTGRES_PASSWORD/JWT_SECRET_KEY даже в тестах.
os.environ.setdefault(
    "JWT_SECRET_KEY", "kz9Qh2Tv7Lm4Xs8Rd1Fn6Jp0Yw3Bc5Gt7Ne2Ma9Uq4Ih6Ks8Lz1Xc3Vb5Nm7Qr0T"
)
os.environ.setdefault("POSTGRES_PASSWORD", "test")
os.environ.setdefault("BOOTSTRAP_POSTGRES_PASSWORD", "test")
os.environ.setdefault("MAIL_BACKEND", "console")

import pytest  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy.dialects.postgresql import JSONB  # noqa: E402
from sqlalchemy.ext.asyncio import (  # noqa: E402
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.ext.compiler import compiles  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.core.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models.base import Base  # noqa: E402


@compiles(JSONB, "sqlite")
def _jsonb_sqlite(type_: JSONB, compiler: object, **kw: object) -> str:
    """Отрисовать колонку JSONB как TEXT для диалекта SQLite (тесты без PG)."""
    return "TEXT"


def json_dumps(value: object) -> str:
    """Сериализатор JSON для SQLite: ensure_ascii=False (кириллица в аудите)."""
    return json.dumps(value, ensure_ascii=False, default=str)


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


@pytest.fixture
def settings() -> Settings:
    """Настройки тестового прогона: быстрый PBKDF2, OTP max_attempts=3."""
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
