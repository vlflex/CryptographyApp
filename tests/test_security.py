"""Тесты JWT-утилит и хэширования кодов (app/core/security.py).

Round-trip всех трёх типов токенов, просроченный токен, подмена scope,
битая подпись, детерминированность хэша кода с солью.
"""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pytest

from app.core.config import Settings
from app.core.constants import SCOPE_ACCESS, SCOPE_PENDING, SCOPE_REFRESH
from app.core.security import (
    TokenError,
    create_access_token,
    create_pending_token,
    create_refresh_token,
    decode_token,
    generate_code_hash,
    hash_code,
)


def test_access_token_roundtrip(settings: Settings) -> None:
    """Созданный access-токен декодируется с теми же sub/rank/tv/scope."""
    uid = uuid.uuid4()
    token = create_access_token(uid, "admin", 3, settings)
    payload = decode_token(token, settings, expected_scope=SCOPE_ACCESS)
    assert payload["sub"] == str(uid)
    assert payload["rank"] == "admin"
    assert payload["tv"] == 3
    assert payload["scope"] == SCOPE_ACCESS
    assert payload["exp"] > time.time()


def test_refresh_token_roundtrip(settings: Settings) -> None:
    """Refresh-токен содержит sub/tv и scope=refresh, но не rank."""
    uid = uuid.uuid4()
    token = create_refresh_token(uid, 1, settings)
    payload = decode_token(token, settings, expected_scope=SCOPE_REFRESH)
    assert payload["sub"] == str(uid)
    assert payload["tv"] == 1
    assert "rank" not in payload


def test_pending_token_roundtrip(settings: Settings) -> None:
    """Pending-токен несёт список пройденных факторов amr."""
    uid = uuid.uuid4()
    token = create_pending_token(uid, ["pwd"], settings)
    payload = decode_token(token, settings, expected_scope=SCOPE_PENDING)
    assert payload["amr"] == ["pwd"]
    assert payload["scope"] == SCOPE_PENDING


def test_expired_token_rejected(settings: Settings) -> None:
    """Просроченный JWT → TokenError (проверка exp обязательна)."""
    expired: dict[str, Any] = {
        "sub": str(uuid.uuid4()),
        "scope": SCOPE_ACCESS,
        "rank": "user",
        "tv": 0,
        "iat": datetime.now(UTC) - timedelta(hours=2),
        "exp": datetime.now(UTC) - timedelta(hours=1),
    }
    token = jwt.encode(
        expired, settings.jwt_secret_key.get_secret_value(), algorithm=settings.jwt_algorithm
    )
    with pytest.raises(TokenError):
        decode_token(token, settings, expected_scope=SCOPE_ACCESS)


def test_wrong_scope_rejected(settings: Settings) -> None:
    """Refresh-токен, переданный туда, где ждём access, отклоняется."""
    token = create_refresh_token(uuid.uuid4(), 0, settings)
    with pytest.raises(TokenError):
        decode_token(token, settings, expected_scope=SCOPE_ACCESS)


def test_tampered_signature_rejected(settings: Settings) -> None:
    """Подписанным другим секретом токен не проходит проверку."""
    forged = jwt.encode(
        {"sub": str(uuid.uuid4()), "scope": SCOPE_ACCESS, "tv": 0, "rank": "admin",
         "exp": datetime.now(UTC) + timedelta(minutes=5)},
        "another-secret-key-not-in-settings-0123456789",
        algorithm="HS256",
    )
    with pytest.raises(TokenError):
        decode_token(forged, settings, expected_scope=SCOPE_ACCESS)


def test_unknown_scope_rejected(settings: Settings) -> None:
    """JWT с произвольным scope (не из белого списка) отклоняется."""
    weird = jwt.encode(
        {"sub": str(uuid.uuid4()), "scope": "superuser",
         "exp": datetime.now(UTC) + timedelta(minutes=5)},
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )
    with pytest.raises(TokenError):
        decode_token(weird, settings)


def test_hash_code_deterministic_and_salted() -> None:
    """hash_code детерминирован; разная соль → разный хэш (анти-радужные таблицы)."""
    salt = bytes.fromhex("aa" * 32)
    other = bytes.fromhex("bb" * 32)
    assert hash_code("123456", salt) == hash_code("123456", salt)
    assert hash_code("123456", salt) != hash_code("123456", other)
    assert len(hash_code("123456", salt)) == 64  # Стрибог-512, ГОСТ 34.11-2018


def test_generate_code_hash_unique_salts() -> None:
    """Один и тот же код при двух вызовах даёт разные (hash, salt)."""
    h1, s1 = generate_code_hash("ABCD-EFGH-KMNP", 32)
    h2, s2 = generate_code_hash("ABCD-EFGH-KMNP", 32)
    assert s1 != s2
    assert h1 != h2
    assert bytes.fromhex(h1) == hash_code("ABCD-EFGH-KMNP", bytes.fromhex(s1))
