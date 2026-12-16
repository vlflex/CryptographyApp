"""Эндпоинт живости /health: статус приложения и доступность БД."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Request, status
from sqlalchemy import text

from app import __version__
from app.core.db import SessionDep
from app.schemas.health import HealthResponse

logger = logging.getLogger("app.health")

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse, status_code=status.HTTP_200_OK)
async def health(request: Request, session: SessionDep) -> HealthResponse:
    """Проверка живости: приложение отвечает, БД пингуется SELECT 1."""
    settings = request.app.state.settings
    database = "ok"
    try:
        await session.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001 — health не должен падать из-за БД
        logger.warning("БД недоступна при /health: %s", exc)
        database = "unavailable"
    return HealthResponse(
        status="ok",
        app_name=settings.app_name,
        app_env=settings.app_env,
        version=__version__,
        database=database,
    )
