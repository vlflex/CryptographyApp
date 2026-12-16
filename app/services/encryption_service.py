"""Сервис шифрования: Кузнечик/RSA, история записей, аудит (FR-U1…U3, FR-AD1).

Храним в БД только шифртекст + параметры дешифрования (IV, key_id, MAC) и
хэш Стрибог-512 открытого текста — открытый текст в БД отсутствует (FR-D1).
RSA/ЭЦП-сервисы предоставляет Агент 1; если модулей ещё нет, алгоритм RSA
вежливо отключается (CryptoError), а ЭЦП в PDF заменяется предупреждением.
"""

from __future__ import annotations

import logging
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.constants import (
    ALGORITHM_KUZNECHIK,
    ALGORITHM_RSA,
    AUDIT_DECRYPT,
    AUDIT_ENCRYPT,
    RANK_ADMIN,
)
from app.crypto.errors import CryptoError
from app.crypto.interfaces import load_crypto_services
from app.crypto.kuznechik_service import KuznechikService
from app.crypto.streebog_service import hash_streebog512
from app.models.audit_log import AuditLog
from app.models.record import Record
from app.models.user import User

logger = logging.getLogger("app.encryption")

GUEST_MAX_BYTES = 1000


class EncryptionService:
    """Операции шифрования/дешифрования и выборки истории для пользователя."""

    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        rsa_cls, sig_cls = load_crypto_services()
        self._rsa_cls = rsa_cls
        self._sig_cls = sig_cls

    # ------------------------------------------------------------------ ключи

    def _kuznechik(self, key_id: str | None) -> tuple[KuznechikService, str]:
        kid = key_id or self._settings.active_kuznechik_key_id
        svc = KuznechikService.from_pool(
            self._settings.kuznechik_pool_path, kid
        )
        return svc, kid

    def _rsa(self, key_id: str | None) -> tuple[object, str]:
        if self._rsa_cls is None:
            raise CryptoError(
                "RSA-сервис недоступен (app/crypto/rsa_service.py не загружен)"
            )
        kid = key_id or self._settings.active_rsa_key_id
        try:
            svc = self._rsa_cls(self._settings.rsa_keystore_path)
        except TypeError:
            # Допускаем конструктор без аргументов (сам читает keystore).
            svc = self._rsa_cls()  # type: ignore[call-arg]
        return svc, kid

    # -------------------------------------------------------------- шифрование

    async def encrypt_message(
        self,
        user_id: uuid.UUID,
        message: str,
        algorithm: str,
        key_id: str | None = None,
        *,
        original_name: str | None = None,
    ) -> Record:
        """Зашифровать сообщение и сохранить запись (только шифртекст)."""
        data = message.encode("utf-8")
        record = await self._encrypt_bytes(
            user_id, data, algorithm, key_id, original_name=original_name
        )
        return record

    async def encrypt_file(
        self,
        user_id: uuid.UUID,
        content: bytes,
        filename: str,
        algorithm: str,
        key_id: str | None = None,
    ) -> Record:
        """Зашифровать содержимое загруженного файла (лимит по размеру)."""
        max_bytes = self._settings.max_upload_size_mb * 1024 * 1024
        if len(content) > max_bytes:
            raise CryptoError(
                f"файл превышает лимит {self._settings.max_upload_size_mb} МБ"
            )
        if not content:
            raise CryptoError("пустой файл")
        return await self._encrypt_bytes(
            user_id, content, algorithm, key_id, original_name=filename[:255]
        )

    async def _encrypt_bytes(
        self,
        user_id: uuid.UUID,
        data: bytes,
        algorithm: str,
        key_id: str | None,
        *,
        original_name: str | None = None,
    ) -> Record:
        if algorithm == ALGORITHM_KUZNECHIK:
            svc, kid = self._kuznechik(key_id)
            ciphertext, iv, mac = svc.encrypt(data)
            iv_str = iv.hex()
        elif algorithm == ALGORITHM_RSA:
            svc, kid = self._rsa(key_id)
            ciphertext = bytes(svc.encrypt(data, kid))  # type: ignore[attr-defined]
            mac = b""
            iv_str = ""
        else:
            raise CryptoError(f"неизвестный алгоритм: {algorithm}")

        record = Record(
            user_id=user_id,
            algorithm=algorithm,
            key_id=kid,
            iv=iv_str or None,
            ciphertext=ciphertext,
            mac=mac or None,
            plaintext_hash=hash_streebog512(data).hex(),
            original_name=original_name,
            size_bytes=len(data),
        )
        self._session.add(record)
        self._session.add(
            AuditLog(
                user_id=user_id,
                action=AUDIT_ENCRYPT,
                details={"algorithm": algorithm, "size": len(data)},
            )
        )
        await self._session.commit()
        await self._session.refresh(record)
        logger.info("Запись %s зашифрована (%s, %d байт)", record.id, algorithm, len(data))
        return record

    def encrypt_guest(self, data: bytes, algorithm: str) -> str:
        """Гостевой демо-режим: шифрование без сохранения в БД (FR-AD1)."""
        if len(data) > GUEST_MAX_BYTES:
            raise CryptoError(f"гостевой лимит: {GUEST_MAX_BYTES} байт")
        if algorithm == ALGORITHM_KUZNECHIK:
            svc, _ = self._kuznechik(None)
            ciphertext, _, _ = svc.encrypt(data)
        elif algorithm == ALGORITHM_RSA:
            svc, kid = self._rsa(None)
            ciphertext = bytes(svc.encrypt(data, kid))  # type: ignore[attr-defined]
        else:
            raise CryptoError(f"неизвестный алгоритм: {algorithm}")
        return ciphertext.hex()

    # ------------------------------------------------------------ дешифрование

    async def get_record(
        self, user: User, record_id: uuid.UUID
    ) -> Record:
        """Найти запись; владелец или админ (FR-U2, FR-AD1)."""
        record = await self._session.get(Record, record_id)
        if record is None:
            raise CryptoError("запись не найдена")
        if user.rank != RANK_ADMIN and record.user_id != user.id:
            raise CryptoError("нет доступа к чужой записи")
        return record

    async def decrypt_record(self, user: User, record_id: uuid.UUID) -> bytes:
        """Проверить целостность (MAC) и вернуть открытый текст (FR-U3)."""
        record = await self.get_record(user, record_id)
        if record.algorithm == ALGORITHM_KUZNECHIK:
            if record.iv is None or record.mac is None:
                raise CryptoError("запись повреждена: нет IV/MAC")
            svc, _ = self._kuznechik(record.key_id)
            plaintext = svc.decrypt(
                record.ciphertext, bytes.fromhex(record.iv), record.mac
            )
        elif record.algorithm == ALGORITHM_RSA:
            svc, _ = self._rsa(record.key_id)
            plaintext = bytes(svc.decrypt(record.ciphertext, record.key_id))  # type: ignore[attr-defined]
        else:
            raise CryptoError(f"неизвестный алгоритм: {record.algorithm}")

        self._session.add(
            AuditLog(
                user_id=user.id,
                action=AUDIT_DECRYPT,
                details={"record_id": str(record.id), "algorithm": record.algorithm},
            )
        )
        await self._session.commit()
        return plaintext

    # ------------------------------------------------------------------ история

    async def get_user_records(
        self, user_id: uuid.UUID, skip: int = 0, limit: int = 50
    ) -> list[Record]:
        """Записи пользователя, новые сверху (FR-U2)."""
        stmt = (
            select(Record)
            .where(Record.user_id == user_id)
            .order_by(Record.created_at.desc())
            .offset(skip)
            .limit(min(limit, 200))
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def get_admin_records(
        self, user: User, skip: int = 0, limit: int = 50
    ) -> list[Record]:
        """Все записи — только для rank=admin (FR-AD1)."""
        if user.rank != RANK_ADMIN:
            raise CryptoError("требуется роль администратора")
        stmt = (
            select(Record)
            .order_by(Record.created_at.desc())
            .offset(skip)
            .limit(min(limit, 200))
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())
