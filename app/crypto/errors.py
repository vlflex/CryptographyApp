"""Доменные ошибки криптоядра: маппятся в HTTP-ответы глобальными обработчиками."""

from __future__ import annotations


class CryptoError(Exception):
    """Базовая ошибка криптоядра."""


class MacMismatchError(CryptoError):
    """Имитовставка не совпала: данные повреждены или подменены (Encrypt-then-MAC)."""


class KeystoreError(CryptoError):
    """Ошибка загрузки/формата хранилища ключей."""


class SignatureError(CryptoError):
    """Некорректная подпись или ключ ЭЦП."""
