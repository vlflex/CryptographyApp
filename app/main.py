"""Фабрика приложения FastAPI: lifespan, состояние, роутеры.

Запуск: uvicorn app.main:app --reload
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app import __version__
from app.core.config import Settings, get_settings
from app.core.db import build_engine, build_session_factory
from app.core.exceptions import register_exception_handlers
from app.core.logging_setup import setup_logging
from app.crypto.rsa_service import RsaService
from app.crypto.signature_service import SignatureService
from app.routers import auth, guest, health, records, ui
from app.services.mail_service import get_mail_backend

logger = logging.getLogger("app")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Ресурсы приложения: создаются на старте, освобождаются на остановке."""
    settings: Settings = app.state.settings
    setup_logging(settings.log_dir / "app.log")
    logger.info("Запуск %s v%s (env=%s)", settings.app_name, __version__, settings.app_env)

    engine = build_engine(settings.database_url, echo=False)
    app.state.engine = engine
    app.state.session_factory = build_session_factory(engine)
    app.state.mail_backend = get_mail_backend(settings)
    logger.info(
        "Пул соединений PostgreSQL создан, mail-бэкенд: %s", settings.mail_backend
    )

    # Крипто-сервисы: пул RSA (OAEP-Стрибог) и ключ ЭЦП ГОСТ 34.10-2018.
    app.state.rsa_service = RsaService.from_keystore(
        settings.rsa_keystore_path, settings.active_rsa_key_id
    )
    logger.info(
        "RSA: загружено %d пар, активна %s",
        len(app.state.rsa_service.key_ids()),
        app.state.rsa_service.active_key_id,
    )
    app.state.signature_service = SignatureService.load_or_create(settings.signature_key_path)
    logger.info("ЭЦП ГОСТ 34.10-2018: ключ %s готов", settings.signature_key_path)

    try:
        yield
    finally:
        await engine.dispose()
        logger.info("Пул соединений закрыт, приложение остановлено")


def create_app() -> FastAPI:
    """Собрать приложение: настройки, lifespan, роутеры, обработчики ошибок."""
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        description="ГОСТ-криптография: RSA-32768, Кузнечик, Стрибог-512, ЭЦП, 3FA",
        lifespan=lifespan,
        debug=settings.debug,
    )
    app.state.settings = settings
    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(records.router)
    app.include_router(records.admin_router)
    app.include_router(guest.router)
    app.include_router(ui.router)
    register_exception_handlers(app)
    return app


app = create_app()