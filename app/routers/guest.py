"""Гостевой демо-режим (FR-AD1): шифрование без аутентификации и без БД.

Лимит 1000 байт; ответ — только hex шифртекста, ничего не сохраняется.
Демонстрирует «один текст — разные ключи/IV — разные шифртексты».
"""

from __future__ import annotations

from fastapi import APIRouter

from app.core.auth_deps import SettingsDep
from app.crypto.errors import CryptoError
from app.schemas.record import GuestEncryptRequest, GuestEncryptResponse
from app.services.encryption_service import EncryptionService

router = APIRouter(prefix="/guest", tags=["guest"])


@router.post("/encrypt", response_model=GuestEncryptResponse)
async def guest_encrypt(
    payload: GuestEncryptRequest, settings: SettingsDep
) -> GuestEncryptResponse:
    """Зашифровать короткое сообщение без сохранения в БД."""
    data = payload.message.encode("utf-8")
    if len(data) > 1000:
        raise CryptoError("гостевой лимит: 1000 байт")
    svc = EncryptionService.__new__(EncryptionService)
    # Без сессии: используем только криптографическую часть сервиса.
    svc._settings = settings  # noqa: SLF001 — сознательная лёгкая сборка
    from app.crypto.interfaces import load_crypto_services

    rsa_cls, sig_cls = load_crypto_services()
    svc._rsa_cls = rsa_cls  # noqa: SLF001
    svc._sig_cls = sig_cls  # noqa: SLF001
    ciphertext_hex = svc.encrypt_guest(data, payload.algorithm)
    return GuestEncryptResponse(
        ciphertext_hex=ciphertext_hex, algorithm=payload.algorithm
    )
