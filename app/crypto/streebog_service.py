"""Стрибог (ГОСТ 34.11-2018) и парольная схема PBKDF2-HMAC-Streebog (Р 50.1.111-2016).

Хэширование — через библиотеку gostcrypto (проверена контрольными примерами
Прил. А ГОСТ 34.11-2018). Схема пароля (FR-C6, FR-C7):
  salt = CSPRNG(32 байта) на пользователя;
  hash = PBKDF2-HMAC-Streebog512(password, salt, iterations, dkLen=64).

Важно о порядке байтов: в тексте ГОСТ векторы записаны в «обратном»
(старший байт слева) порядке; библиотека работает с естественным порядком
байтов, поэтому в тестах вектор сообщения и ожидаемый хэш разворачиваются.
"""

from __future__ import annotations

import hmac
import secrets

import gostcrypto.gosthash as gosthash
import gostcrypto.gostpbkdf as gostpbkdf

from app.core.constants import STREEBOG512_BYTES


def hash_streebog512(data: bytes) -> bytes:
    """Хэш Стрибог-512 (64 байта) по ГОСТ 34.11-2018."""
    return bytes(gosthash.new("streebog512", data=bytearray(data)).digest())


def hash_streebog256(data: bytes) -> bytes:
    """Хэш Стрибог-256 (32 байта) по ГОСТ 34.11-2018."""
    return bytes(gosthash.new("streebog256", data=bytearray(data)).digest())


def new_salt(nbytes: int) -> bytes:
    """Соль из CSPRNG (secrets): уникальна для каждого пользователя/кода."""
    return secrets.token_bytes(nbytes)


def hash_password(password: str, salt: bytes, iterations: int) -> bytes:
    """PBKDF2-HMAC-Streebog512: 64-байтный ключ из пароля и соли (Р 50.1.111-2016)."""
    pbkdf = gostpbkdf.new(
        bytearray(password.encode("utf-8")),
        salt=bytearray(salt),
        counter=iterations,
    )
    return bytes(pbkdf.derive(STREEBOG512_BYTES))


def verify_password(password: str, salt: bytes, iterations: int, expected: bytes) -> bool:
    """Сравнение хэшей в постоянном времени (hmac.compare_digest)."""
    actual = hash_password(password, salt, iterations)
    return hmac.compare_digest(actual, expected)
