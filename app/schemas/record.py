"""Pydantic-схемы записей шифрования (FR-U1…U5): DTO без шифртекста наружу."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

AlgorithmName = Literal["rsa", "kuznechik"]
ExportFormat = Literal["pdf", "txt"]


class EncryptRequest(BaseModel):
    """Шифрование текстового сообщения (макс. 100 КБ, FR-U1)."""

    message: str = Field(min_length=1, max_length=100_000)
    algorithm: AlgorithmName = "kuznechik"
    key_id: str | None = Field(default=None, max_length=64)


class EncryptFileRequest(BaseModel):
    """Шифрование файла (multipart, лимит settings.max_upload_size_mb)."""

    algorithm: AlgorithmName = "kuznechik"
    key_id: str | None = Field(default=None, max_length=64)


class RecordResponse(BaseModel):
    """Запись истории: метаданные БЕЗ шифртекста (FR-D1, FR-U2)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    algorithm: str
    key_id: str
    created_at: datetime
    size_bytes: int
    original_name: str | None = None


class RecordDetailResponse(RecordResponse):
    """Детали после дешифрования: открытый текст + хэш Стрибог-512 (FR-U3)."""

    decrypted_message: str
    plaintext_hash: str


class DecryptRequest(BaseModel):
    """Запрос дешифрования по id записи."""

    record_id: uuid.UUID


class ExportRequest(BaseModel):
    """Запрос экспорта записи в PDF/TXT (FR-U4)."""

    record_id: uuid.UUID
    format: ExportFormat = "pdf"


class SignatureVerifyRequest(BaseModel):
    """Проверка ЭЦП: PDF + отдельный .sig (multipart, FR-U5/D.5)."""

    valid: bool
    details: str | None = None


class GuestEncryptRequest(BaseModel):
    """Гостевой демо-режим: до 1000 байт, без сохранения в БД (FR-AD1)."""

    message: str = Field(min_length=1, max_length=1000)
    algorithm: AlgorithmName = "kuznechik"


class GuestEncryptResponse(BaseModel):
    """Ответ гостевого шифрования: только hex шифртекста и алгоритм."""

    ciphertext_hex: str
    algorithm: str
