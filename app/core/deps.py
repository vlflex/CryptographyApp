"""DI-зависимости FastAPI: текущий пользователь, роли, pending-этап 3FA.

Токен извлекается из заголовка ``Authorization: Bearer <jwt>`` (HTTPBearer).
Access-токен проверяется двойным образом: подпись/срок — JWT, актуальность
сессии — совпадением claim ``tv`` с ``users.token_version`` (инвалидация
всех токенов при сбросе пароля, FR-A5).
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import Settings
from app.core.constants import RANK_ADMIN, SCOPE_ACCESS, SCOPE_PENDING
from app.core.db import SessionDep
from app.core.security import TokenError, decode_token
from app.models.user import User
from app.services.auth_service import AuthService
from app.services.mail_service import MailBackend

# auto_error=False: сами формируем 401 с понятным detail.
# Singleton на уровне модуля — иначе ruff B008 запрещает Depends() в дефолтах.
bearer_scheme = HTTPBearer(auto_error=False)
BearerCreds = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)]


def get_settings_dep(request: Request) -> Settings:
    """Настройки приложения из app.state (задаются в create_app/lifespan)."""
    settings: Settings = request.app.state.settings
    return settings


SettingsDep = Annotated[Settings, Depends(get_settings_dep)]


def get_mail_dep(request: Request) -> MailBackend:
    """Mail-бэкенд из app.state (создаётся на старте lifespan)."""
    backend: MailBackend = request.app.state.mail_backend
    return backend


MailDep = Annotated[MailBackend, Depends(get_mail_dep)]


def get_auth_service(
    session: SessionDep, settings: SettingsDep, mail: MailDep
) -> AuthService:
    """Собрать сервис аутентификации на текущий запрос."""
    return AuthService(session=session, settings=settings, mail=mail)


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]


async def _extract_bearer(
    request: Request, credentials: HTTPAuthorizationCredentials | None
) -> str:
    """Достать токен из заголовка Authorization; отсутствие → 401."""
    if credentials is None or not credentials.credentials:
        # резервный путь: ?token= — упрощает тесты и Swagger «Authorize»
        token = request.query_params.get("token", "")
        if token:
            return token
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Требуется заголовок Authorization: Bearer <token>",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return credentials.credentials


async def get_current_user(
    request: Request,
    session: SessionDep,
    settings: SettingsDep,
    credentials: BearerCreds,
) -> User:
    """Пользователь по access-JWT: scope, подпись, срок, tv, наличие в БД."""
    token = await _extract_bearer(request, credentials)
    try:
        payload = decode_token(token, settings, expected_scope=SCOPE_ACCESS)
    except TokenError as exc:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, str(exc), headers={"WWW-Authenticate": "Bearer"}
        ) from exc
    user = await session.get(User, uuid.UUID(payload["sub"]))
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Пользователь не найден")
    if int(payload["tv"]) != user.token_version:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Сессия сброшена (изменён пароль), войдите заново",
        )
    return user


CurrentUserDep = Annotated[User, Depends(get_current_user)]


async def require_admin(user: CurrentUserDep) -> User:
    """RBAC: доступ только для rank=admin (FR-A1, FR-AD1)."""
    if user.rank != RANK_ADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Требуются права администратора")
    return user


AdminUserDep = Annotated[User, Depends(require_admin)]


async def get_pending_user(
    request: Request,
    settings: SettingsDep,
    credentials: BearerCreds,
) -> dict[str, Any]:
    """Claims pending-JWT этапа 3FA (scope=pending_3fa) без обращения к БД."""
    token = await _extract_bearer(request, credentials)
    try:
        return decode_token(token, settings, expected_scope=SCOPE_PENDING)
    except TokenError as exc:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, str(exc), headers={"WWW-Authenticate": "Bearer"}
        ) from exc


PendingClaimsDep = Annotated[dict[str, Any], Depends(get_pending_user)]
