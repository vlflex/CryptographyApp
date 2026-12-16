"""Совместимость импортов: канонические DI-зависимости живут в app.core.deps.

Прежний dev-fallback вручную разбирал JWT и вызывал
app.core.deps.get_current_user с неполной сигнатурой (2 аргумента вместо 4),
из-за чего все эндпоинты /records/* падали с TypeError. Модуль оставлен
только как точка реэкспорта, чтобы не менять импорты в роутерах.
"""

from __future__ import annotations

from app.core.deps import (
    AdminUserDep,
    AuthServiceDep,
    CurrentUserDep,
    MailDep,
    PendingClaimsDep,
    SettingsDep,
    get_auth_service,
    get_current_user,
    get_mail_dep,
    get_settings_dep,
    require_admin,
)

__all__ = [
    "AdminUserDep",
    "AuthServiceDep",
    "CurrentUserDep",
    "MailDep",
    "PendingClaimsDep",
    "SettingsDep",
    "get_auth_service",
    "get_current_user",
    "get_mail_dep",
    "get_settings_dep",
    "require_admin",
]