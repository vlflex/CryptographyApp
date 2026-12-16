"""Сервис шифрования: Кузнечик/RSA, история записей, аудит (FR-U1…U3, FR-AD1).

Храним в БД только шифртекст + параметры дешифрования (IV, key_id, MAC) и
хэш Стрибог-512 открытого текста — открытый текст в БД отсутствует (FR-D1).
CPU-ёмкие операции выполняются в threadpool, чтобы не блокировать event loop
(RSA-32768 с CRT — единицы секунд на блок).
"""

from __future__ import annotations

import logging
import uuid
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from app.core.config import Settings
from app.core.constants import (
    ALGORITHM_KUZNECHIK,
    ALGORITHM_RSA,
    AUDIT_DECRYPT,
    AUDIT_ENCRYPT,
    RANK_ADMIN,
)
from app.crypto.errors import CryptoError
from app.crypto.kuznechik_service import KuznechikService
from app.crypto.streebog_service import hash_streebog512
from app.models.audit_log import AuditLog
from app.models.record import Record
from app.models.user import User

if TYPE_CHECKING:
    from app.crypto.rsa_service import RsaService
    from app.crypto.signature_service import SignatureService

logger = logging.getLogger("app.encryption")

GUEST_MAX_BYTES = 1000
MAX_HISTORY_LIMIT = 200

# Кэш загруженных RSA-пулов: (абсолютный путь, mtime файла, key_id) → сервис.
# Без него каждый запрос заново читал и валидировал все пары пула
# (для 24 пар по 32768 бит — сотни миллисекунд на пустом месте).
_RSA_CACHE: dict[tuple[str, int, str], RsaService] = {}


def load_crypto_services() -> tuple[type[RsaService] | None, type[SignatureService] | None]:
    """Вернуть классы RSA/ЭЦП либо None, если модули криптоядра недоступны."""
    rsa_cls: type[RsaService] | None = None
    sig_cls: type[SignatureService] | None = None
    try:
        from app.crypto.rsa_service import RsaService as _RsaService

        rsa_cls = _RsaService
    except ImportError:  # pragma: no cover
        logger.warning("app/crypto/rsa_service.py недоступен: алгоритм RSA отключён")
    try:
        from app.crypto.signature_service import SignatureService as _SignatureService

        sig_cls = _SignatureService
    except ImportError:  # pragma: no cover
        logger.warning("app/crypto/signature_service.py недоступен: ЭЦП отключена")
    return rsa_cls, sig_cls


class EncryptionService:
    """Операции шифрования/дешифрования и выборки истории для пользователя."""

    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        """Принять сессию БД и настройки; определить доступные криптосервисы."""
        self._session = session
        self._settings = settings
        self._rsa_cls, self._sig_cls = load_crypto_services()

    # ------------------------------------------------------------------ ключи

    def _kuznechik(self, key_id: str | None) -> tuple[KuznechikService, str]:
        """Сервис Кузнечика из пула и фактически использованный key_id."""
        kid = key_id or self._settings.active_kuznechik_key_id
        svc = KuznechikService.from_pool(self._settings.kuznechik_pool_path, kid)
        return svc, kid

    def _rsa(self, key_id: str | None) -> tuple[RsaService, str]:
        """Сервис RSA из JSONL-пула; пул кэшируется по пути и времени изменения."""
        if self._rsa_cls is None:
            raise CryptoError("RSA-сервис недоступен (app/crypto/rsa_service.py не загружен)")
        kid = key_id or self._settings.active_rsa_key_id
        path = self._settings.rsa_keystore_path
        try:
            cache_key = (str(path.resolve()), path.stat().st_mtime_ns, kid)
        except OSError as exc:
            raise CryptoError(f"keystore RSA недоступен: {exc}") from exc
        cached = _RSA_CACHE.get(cache_key)
        if cached is None:
            cached = self._rsa_cls.from_keystore(path, kid)
            _RSA_CACHE[cache_key] = cached
        return cached, kid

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
        return await self._encrypt_bytes(
            user_id, data, algorithm, key_id, original_name=original_name
        )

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
            raise CryptoError(f"файл превышает лимит {self._settings.max_upload_size_mb} МБ")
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
        """Общий путь шифрования: выбор алгоритма, запись в БД, аудит."""
        iv_str: str | None = None
        mac: bytes | None = None

        if algorithm == ALGORITHM_KUZNECHIK:
            kuz, kid = self._kuznechik(key_id)
            ciphertext, iv, mac_value = await run_in_threadpool(kuz.encrypt, data)
            iv_str = iv.hex()
            mac = mac_value
        elif algorithm == ALGORITHM_RSA:
            rsa, kid = self._rsa(key_id)
            ciphertext, kid = await run_in_threadpool(rsa.encrypt, data, kid)
        else:
            raise CryptoError(f"неизвестный алгоритм: {algorithm}")

        record = Record(
            user_id=user_id,
            algorithm=algorithm,
            key_id=kid,
            iv=iv_str,
            ciphertext=ciphertext,
            mac=mac,
            plaintext_hash=hash_streebog512(data).hex(),
            original_name=original_name,
            size_bytes=len(data),
        )
        self._session.add(record)
        self._session.add(
            AuditLog(
                user_id=user_id,
                action=AUDIT_ENCRYPT,
                details={"algorithm": algorithm, "size": len(data), "key_id": kid},
            )
        )
        await self._session.commit()
        await self._session.refresh(record)
        logger.info("Запись %s зашифрована (%s, %d байт)", record.id, algorithm, len(data))
        return record

    def encrypt_guest(self, data: bytes, algorithm: str) -> str:
        """Гостевой демо-режим: шифрование без сохранения в БД (FR-A1).

        Синхронный метод (CPU-bound): вызывающий роутер объявляется ``def``
        либо оборачивает вызов в run_in_threadpool.
        """
        if len(data) > GUEST_MAX_BYTES:
            raise CryptoError(f"гостевой лимит: {GUEST_MAX_BYTES} байт")
        if algorithm == ALGORITHM_KUZNECHIK:
            kuz, _ = self._kuznechik(None)
            ciphertext, _, _ = kuz.encrypt(data)
        elif algorithm == ALGORITHM_RSA:
            rsa, kid = self._rsa(None)
            ciphertext, _ = rsa.encrypt(data, kid)
        else:
            raise CryptoError(f"неизвестный алгоритм: {algorithm}")
        return ciphertext.hex()

    # ------------------------------------------------------------ дешифрование

    async def get_record(self, user: User, record_id: uuid.UUID) -> Record:
        """Найти запись; доступ только владельцу или админу (FR-U2, FR-AD1)."""
        record = await self._session.get(Record, record_id)
        if record is None:
            raise CryptoError("запись не найдена")
        if user.rank != RANK_ADMIN and record.user_id != user.id:
            raise CryptoError("нет доступа к чужой записи")
        return record

    async def decrypt_record(self, user: User, record_id: uuid.UUID) -> bytes:
        """Проверить целостность (MAC для Кузнечика) и вернуть открытый текст."""
        record = await self.get_record(user, record_id)
        if record.algorithm == ALGORITHM_KUZNECHIK:
            if record.iv is None or record.mac is None:
                raise CryptoError("запись повреждена: нет IV/MAC")
            kuz, _ = self._kuznechik(record.key_id)
            plaintext = await run_in_threadpool(
                kuz.decrypt, record.ciphertext, bytes.fromhex(record.iv), record.mac
            )
        elif record.algorithm == ALGORITHM_RSA:
            rsa, _ = self._rsa(record.key_id)
            plaintext = await run_in_threadpool(rsa.decrypt, record.ciphertext)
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
        """Записи пользователя, новые сверху (FR-U3)."""
        stmt = (
            select(Record)
            .where(Record.user_id == user_id)
            .order_by(Record.created_at.desc())
            .offset(skip)
            .limit(min(limit, MAX_HISTORY_LIMIT))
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
            .limit(min(limit, MAX_HISTORY_LIMIT))
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())