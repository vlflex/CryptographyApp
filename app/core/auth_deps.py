"""DI-зависимости FastAPI для прикладного слоя (Агент 3).

``get_current_user``/``require_admin`` предоставляет Агент 2 в
``app/core/deps.py``. Пока модуля нет (параллельная разработка), здесь —
dev-fallback, совместимый по сигнатуре: читает ``Authorization: Bearer <jwt>``
(HS256, claims sub/token_version) и поднимает User из БД. Как только
app.core.deps появится, его реализации получают приоритет.
"""

from __future__ import annotations

import uuid
from typing import Annotated

import jwt as pyjwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.constants import RANK_ADMIN, SCOPE_ACCESS
from app.core.db import SessionDep
from app.models.user import User


def _settings_dep(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


SettingsDep = Annotated[Settings, Depends(_settings_dep)]


async def _fallback_current_user(
    request: Request, session: SessionDep, settings: SettingsDep
) -> User:
    """Запасная проверка JWT (совместима с контрактом Агент 2)."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Требуется авторизация")
    token = header.removeprefix("Bearer ").strip()
    try:
        payload = pyjwt.decode(
            token,
            settings.jwt_secret_key.get_secret_value(),
            algorithms=[settings.jwt_algorithm],
        )
    except pyjwt.PyJWTError as exc:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, f"Некорректный токен: {exc}"
        ) from exc
    if payload.get("scope") != SCOPE_ACCESS:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Неверная область токена")
    try:
        user_id = uuid.UUID(str(payload["sub"]))
    except (KeyError, ValueError) as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Нет sub в токене") from exc
    user = await session.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Пользователь не найден")
    if int(payload.get("token_version", user.token_version)) != user.token_version:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Сессия инвалидирована")
    return user


def _resolve_deps() -> tuple:
    """Взять get_current_user/require_admin из app.core.deps (Агент 2) или fallback."""
    try:
        from app.core.deps import get_current_user, require_admin

        return get_current_user, require_admin
    except ImportError:
        return _fallback_current_user, _fallback_current_user


_get_current_user, _require_admin_base = _resolve_deps()


async def get_current_user(request: Request, session: SessionDep) -> User:
    if _get_current_user is _fallback_current_user:
        settings = request.app.state.settings
        return await _fallback_current_user(request, session, settings)
    result = _get_current_user(request, session)
    if hasattr(result, "__await__"):
        result = await result
    return result  # type: ignore[return-value]


async def require_admin(user: Annotated[User, Depends(get_current_user)]) -> User:
    if _require_admin_base is not _fallback_current_user:
        result = _require_admin_base(user)
        if hasattr(result, "__await__"):
            result = await result
        return result  # type: ignore[return-value]
    if user.rank != RANK_ADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Требуется роль администратора")
    return user


CurrentUserDep = Annotated[User, Depends(get_current_user)]
AdminUserDep = Annotated[User, Depends(require_admin)]
