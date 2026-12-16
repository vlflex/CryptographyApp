"""Общие фикстуры тестов: SQLite in-memory, тестовый keystore, mail-заглушка.

PostgreSQL в тестовой среде может отсутствовать, поэтому используется
in-memory SQLite: JSONB отображается на TEXT через компилятор-хук.
Криптохранилища создаются во временном каталоге — боевой keystore не трогается.
"""

from __future__ import annotations

import os

# Обязательные переменные задаются ДО импорта app.main: на импорте модуля
# выполняется create_app() → get_settings(), которому нужны пароли и JWT-ключ.
os.environ.setdefault(
    "JWT_SECRET_KEY", "kz9Qh2Tv7Lm4Xs8Rd1Fn6Jp0Yw3Bc5Gt7Ne2Ma9Uq4Ih6Ks8Lz1Xc3Vb5Nm7Qr0T"
)
os.environ.setdefault("POSTGRES_PASSWORD", "test")
os.environ.setdefault("BOOTSTRAP_POSTGRES_PASSWORD", "test")
os.environ.setdefault("MAIL_BACKEND", "console")

import json  # noqa: E402
import secrets  # noqa: E402
import shutil  # noqa: E402
import uuid  # noqa: E402
from collections.abc import AsyncIterator  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy import JSON, TypeDecorator  # noqa: E402
from sqlalchemy.dialects.postgresql import JSONB  # noqa: E402
from sqlalchemy.ext.asyncio import (  # noqa: E402
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.ext.compiler import compiles  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.core.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models.base import Base  # noqa: E402

REPO_RSA_KEYSTORE = Path("keystore/rsa_keys.jsonl")


@compiles(JSONB, "sqlite")
def _jsonb_sqlite(type_: JSONB, compiler: object, **kw: object) -> str:
    """Отрисовать колонку JSONB как TEXT для диалекта SQLite (тесты без PG)."""
    return "TEXT"


class CompatJSON(TypeDecorator):
    """Замена PostgreSQL-специфичного JSONB на переносимый JSON в тестах."""

    impl = JSON
    cache_ok = True


def json_dumps(value: object) -> str:
    """Сериализатор JSON для SQLite: ensure_ascii=False (кириллица в аудите)."""
    return json.dumps(value, ensure_ascii=False, default=str)


def _patch_jsonb_for_sqlite() -> None:
    """Подменить тип колонки details в AuditLog на переносимый JSON."""
    from app.models.audit_log import AuditLog

    AuditLog.__table__.c["details"].type = CompatJSON()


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
        for _email, code, sent_purpose in reversed(self.sent):
            if sent_purpose == purpose:
                return code
        raise AssertionError(f"Код purpose={purpose} не отправлялся")


def _write_rsa_keystore(target: Path) -> None:
    """Подготовить RSA-пул для тестов: копия dev-пула либо генерация 2 пар.

    Быстрый путь — скопировать уже существующий dev-keystore (21 пара 2048 бит).
    Если его нет (свежий клон), генерируем 2 пары штатным генератором проекта.
    """
    if REPO_RSA_KEYSTORE.exists():
        shutil.copyfile(REPO_RSA_KEYSTORE, target)
        return
    from scripts.generate_keys import gen_pair

    with target.open("w", encoding="utf-8") as handle:
        for index in (1, 2):
            handle.write(json.dumps(gen_pair(2048, index)) + "\n")


@pytest.fixture(scope="session")
def keystore_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Временные криптохранилища: пул Кузнечика и пул RSA-пар."""
    root = tmp_path_factory.mktemp("keystore")
    pool = {
        "enc": {"K01": secrets.token_hex(32), "K02": secrets.token_hex(32)},
        "mac": {"K01": secrets.token_hex(32), "K02": secrets.token_hex(32)},
        "active": "K01",
    }
    (root / "kuznechik_pool.json").write_text(json.dumps(pool), encoding="utf-8")
    _write_rsa_keystore(root / "rsa_keys.jsonl")
    return root


@pytest.fixture
def settings(keystore_dir: Path) -> Settings:
    """Настройки тестового прогона: быстрый PBKDF2, пути keystore в tmp."""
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
        active_rsa_key_id="rsa-2048-01",
        max_upload_size_mb=2,
    )


@pytest.fixture
async def engine() -> AsyncIterator[Any]:
    """In-memory SQLite: одна общая база на фикстуру (StaticPool)."""
    eng = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
        json_serializer=json_dumps,
        json_deserializer=json.loads,
    )
    import app.models  # noqa: F401 — регистрация всех таблиц в Base.metadata

    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield eng
    await eng.dispose()


@pytest.fixture
async def session_factory(engine: Any) -> async_sessionmaker[AsyncSession]:
    """Фабрика асинхронных сессий поверх тестового движка."""
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest_asyncio.fixture
async def session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Сессия для юнит-тестов сервисов и репозиториев."""
    _patch_jsonb_for_sqlite()
    async with session_factory() as sess:
        yield sess


@pytest.fixture
async def client(
    session_factory: async_sessionmaker[AsyncSession], settings: Settings
) -> AsyncIterator[AsyncClient]:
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
    """Создать объект User (добавление в сессию выполняет вызывающий)."""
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