"""Контракты криптоядра (Агент 1): протоколы сервисов RSA и ЭЦП.

Агенты работают параллельно; чтобы слой сервисов/UI (Агент 3) не зависел от
фактического наличия ``rsa_service``/``signature_service``, здесь описаны
typing-протоколы интерфейсов. Реализации Агент 1 обязаны им соответствовать.

Фабрика :func:`load_crypto_services` динамически подключает модули, если они
уже созданы Агентом 1, иначе возвращает ``None`` — вызывающий код сам решает,
как деградировать (например, отключить алгоритм в UI).
"""

from __future__ import annotations

import importlib
from typing import Protocol, runtime_checkable


@runtime_checkable
class RsaServiceProtocol(Protocol):
    """RSA-OAEP(Стрибог-512), пул ключей из JSONL-keystore (FR-C1, FR-C2)."""

    def encrypt(self, data: bytes, key_id: str | None = None) -> bytes:
        """Разбить на блоки OAEP, зашифровать, вернуть склеенный шифртекст."""
        ...

    def decrypt(self, ciphertext: bytes, key_id: str | None = None) -> bytes:
        """Обратная операция: расшифровать все блоки, проверить длину."""
        ...


@runtime_checkable
class SignatureServiceProtocol(Protocol):
    """ЭЦП ГОСТ 34.10-2018 (кривая 512 бит) поверх Стрибог-512 (FR-C8, FR-C9)."""

    def sign(self, data: bytes) -> bytes:
        """Подписать данные: вернуть подпись r||s (128 байт, little-endian)."""
        ...

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Проверить подпись по открытому ключу хранилища (True/False)."""
        ...

    @property
    def public_key_hex(self) -> str:
        """Открытый ключ (x||y hex) для отображения в метаданных/PDF."""
        ...


def load_crypto_services() -> tuple[object | None, object | None]:
    """Вернуть (RsaService, SignatureService) из app.crypto, если они есть.

    Динамический импорт нужен из-за параллельной разработки: модули
    ``app.crypto.rsa_service`` и ``app.crypto.signature_service`` создаёт
    Агент 1. Если модуля ещё нет — соответствующий элемент кортежа ``None``.
    """
    rsa_cls: object | None = None
    sig_cls: object | None = None
    try:
        mod = importlib.import_module("app.crypto.rsa_service")
        rsa_cls = getattr(mod, "RsaService", None)
    except ImportError:
        rsa_cls = None
    try:
        mod = importlib.import_module("app.crypto.signature_service")
        sig_cls = getattr(mod, "SignatureService", None)
    except ImportError:
        sig_cls = None
    return rsa_cls, sig_cls
