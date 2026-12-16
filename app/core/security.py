"""JWT-утилиты (access/refresh/pending) и хэширование одноразовых кодов.

Три области действия токенов (claim ``scope``): ``access``, ``refresh``,
``pending_3fa``. Pending-токен живёт коротко (PENDING_TOKEN_TTL_SECONDS) и
содержит список уже пройденных факторов в claim ``amr`` (FR-A3, C.5).

Коды (e-mail OTP, recovery) хэшируются Стрибогом-512 с уникальной солью
(FR-C6, FR-A6); пароли — PBKDF2-HMAC-Streebog (см. app/crypto/streebog_service).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from jwt.exceptions import InvalidTokenError

from app.core.config import Settings
from app.core.constants import (
    SCOPE_ACCESS,
    SCOPE_PENDING,
    SCOPE_REFRESH,
    STREEBOG512_BYTES,
)
from app.crypto.streebog_service import hash_streebog512, new_salt

# Время жизни pending-токена: за 10 минут нужно успеть пройти e-mail и TOTP.
PENDING_TOKEN_TTL_SECONDS = 600

# Ожидаемые scope'ы для каждого типа токена; проверка — в decode_token.
VALID_SCOPES: frozenset[str] = frozenset({SCOPE_ACCESS, SCOPE_REFRESH, SCOPE_PENDING})


class TokenError(Exception):
    """Некорректный JWT: подпись, срок, scope или обязательные claims."""


def _utcnow() -> datetime:
    """Текущее время в UTC (используется и в тестах через freezegun-патчи)."""
    return datetime.now(UTC)


def _encode(payload: dict[str, Any], settings: Settings) -> str:
    """Подписать payload JWT секретом из настроек и вернуть токен (str)."""
    token: str = jwt.encode(
        payload,
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )
    return token


def create_access_token(
    user_id: uuid.UUID | str,
    rank: str,
    token_version: int,
    settings: Settings,
) -> str:
    """Access-токен: sub, rank, tv (версия токенов), scope=access (FR-C2 блока A)."""
    now = _utcnow()
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "rank": rank,
        "tv": token_version,
        "scope": SCOPE_ACCESS,
        "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_ttl_minutes),
    }
    return _encode(payload, settings)


def create_refresh_token(user_id: uuid.UUID | str, token_version: int, settings: Settings) -> str:
    """Refresh-токен: только sub/tv/scope=refresh; длинный TTL (дней)."""
    now = _utcnow()
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "tv": token_version,
        "scope": SCOPE_REFRESH,
        "iat": now,
        "exp": now + timedelta(days=settings.refresh_token_ttl_days),
    }
    return _encode(payload, settings)


def create_pending_token(user_id: uuid.UUID | str, amr: list[str], settings: Settings) -> str:
    """Pending-токен этапа 3FA: scope=pending_3fa, amr — пройденные факторы."""
    now = _utcnow()
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "amr": amr,
        "scope": SCOPE_PENDING,
        "iat": now,
        "exp": now + timedelta(seconds=PENDING_TOKEN_TTL_SECONDS),
    }
    return _encode(payload, settings)


def decode_token(
    token: str, settings: Settings, *, expected_scope: str | None = None
) -> dict[str, Any]:
    """Проверить подпись/срок/claims JWT; при несовпадении — TokenError.

    :param expected_scope: если задан, scope токена обязан ему равняться
        (защита от подмены refresh вместо access и наоборот).
    """
    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            settings.jwt_secret_key.get_secret_value(),
            algorithms=[settings.jwt_algorithm],
            options={"require": ["exp", "sub"]},
        )
    except InvalidTokenError as exc:
        raise TokenError(f"Некорректный токен: {exc}") from exc

    scope = payload.get("scope")
    if scope not in VALID_SCOPES:
        raise TokenError(f"Неизвестный scope токена: {scope!r}")
    if expected_scope is not None and scope != expected_scope:
        raise TokenError(f"Ожидался scope {expected_scope!r}, получен {scope!r}")
    if scope == SCOPE_ACCESS and "rank" not in payload:
        raise TokenError("Access-токен без claim 'rank'")
    if scope in {SCOPE_ACCESS, SCOPE_REFRESH} and "tv" not in payload:
        raise TokenError("Токен без claim 'tv' (версия токенов)")
    if scope == SCOPE_PENDING and not isinstance(payload.get("amr"), list):
        raise TokenError("Pending-токен без claim 'amr'")
    return payload


def hash_code(code: str, salt: bytes) -> bytes:
    """Хэш одноразового кода: Стрибог-512(salt || code), 64 байта (ГОСТ 34.11-2018)."""
    return hash_streebog512(salt + code.encode("utf-8"))


def generate_code_hash(code: str, salt_bytes: int) -> tuple[str, str]:
    """Вернуть (hex-хэш кода, hex-соль) для записи в БД.

    Соль генерируется CSPRNG отдельно на каждый код — как и для паролей,
    чтобы исключить сравнение хэшей по радужным таблицам.
    """
    salt = new_salt(salt_bytes)
    digest = hash_code(code, salt)
    assert len(digest) == STREEBOG512_BYTES
    return digest.hex(), salt.hex()
