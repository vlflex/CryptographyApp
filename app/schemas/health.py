"""DTO для эндпоинта /health."""

from __future__ import annotations

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Ответ проверки живости приложения."""

    status: str
    app_name: str
    app_env: str
    version: str
    database: str
